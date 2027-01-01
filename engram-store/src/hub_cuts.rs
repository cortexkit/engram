//! Local session ownership and hub-cut persistence.
//!
//! Cloud enrollment is optional for locally held sessions. The tables here keep
//! the local WAL usable when cloud bookkeeping is cleared, and keep hub moves
//! independent of that cloud lifecycle.

use std::collections::BTreeSet;

use super::{
    archives::{self, ArchiveSealRequest, SessionCutKind},
    *,
};

pub mod cleanup;
mod handoff;
pub(crate) mod held;
mod import;
pub(crate) use handoff::latch_source;
pub mod old_container;
pub mod owner;
mod receiver_read;
mod sealed_cloud;
pub use receiver_read::{HubReceiverManifest, HubReceiverPage};
pub(crate) mod receiver_mode;
mod staged;
use receiver_mode::{receiver_jobs, ReceiverMode};
pub(crate) mod lost;
mod transfer_start;
mod visibility;

use transfer_start::TransferSelection;
pub use transfer_start::{RetrySeal, SealAttempt, TransferCoverage, TransferStart, TransferStarts};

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

// Bit 0 tracks a pending source upload. Bit 1 tracks any outstanding delete,
// including deletes held until a live uploader stops and deletes backing off.
pub(crate) const HUB_WORK_MIGRATION: Migration = Migration {
    version: 69,
    statements: r#"
    ALTER TABLE session_cuts ADD COLUMN hub_work INTEGER NOT NULL DEFAULT 0
        CHECK(hub_work BETWEEN 0 AND 3);

    UPDATE session_cuts SET hub_work=1
        WHERE route='hub'
            AND json_extract(CAST(data AS TEXT), '$.local')=1
            AND json_extract(CAST(data AS TEXT), '$.state')='pending'
            AND json_extract(CAST(data AS TEXT), '$.abort_requested')=0;
    UPDATE session_cuts SET hub_work=hub_work | 2
        WHERE route='hub' AND cut_id IN (SELECT cut_id FROM session_hub_outstanding_deletes);

    CREATE INDEX session_cuts_hub_work ON session_cuts(hub_work,cut_id) WHERE hub_work<>0;

    CREATE TRIGGER session_hub_delete_queued AFTER INSERT ON session_hub_outstanding_deletes
    BEGIN
        UPDATE session_cuts SET hub_work=hub_work | 2 WHERE cut_id=NEW.cut_id AND (hub_work & 2)=0;
    END;
    CREATE TRIGGER session_hub_delete_finished AFTER DELETE ON session_hub_outstanding_deletes
    BEGIN
        UPDATE session_cuts SET hub_work=hub_work & ~2 WHERE cut_id=OLD.cut_id
            AND NOT EXISTS (SELECT 1 FROM session_hub_outstanding_deletes WHERE cut_id=OLD.cut_id);
    END;
    "#,
};

pub(crate) const CHUNKED_IMPORT_MIGRATION: Migration = Migration {
    version: 70,
    statements: "ALTER TABLE session_hub_takeover_streams ADD COLUMN started INTEGER NOT NULL DEFAULT 0 CHECK(started IN (0,1));",
};

pub(crate) const IMPORT_START_MIGRATION: Migration = Migration {
    version: 91,
    statements: "
    -- How far a stream reached on this computer when its import began: 0 if only
    -- other streams of its session were here. NULL if nothing of the session was
    -- here, or if a version without this column began the import.
    ALTER TABLE session_hub_takeover_streams ADD COLUMN end_before INTEGER
        CHECK(end_before IS NULL OR end_before>=0);",
};

pub(crate) const SEALED_KEY_SCHEME_MIGRATION: Migration = Migration {
    version: 76,
    statements: r#"
    -- Keep old 80-byte rows intact. The hub protocol refuses them on use.
    CREATE TABLE session_hub_upload_jobs_new (
        cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id),
        state TEXT NOT NULL CHECK(state IN ('queued','uploading','failed')),
        objects INTEGER NOT NULL DEFAULT 0 CHECK(objects>=0),
        object_count INTEGER NOT NULL DEFAULT 0 CHECK(object_count>=0),
        bytes INTEGER NOT NULL DEFAULT 0 CHECK(bytes>=0),
        manifest_sha256 BLOB CHECK(manifest_sha256 IS NULL OR length(manifest_sha256)=32),
        sealed_key BLOB CHECK(sealed_key IS NULL OR length(sealed_key) BETWEEN 80 AND 4096),
        failure_code TEXT,
        failure_detail TEXT,
        release_outcome TEXT,
        CHECK((manifest_sha256 IS NULL)=(sealed_key IS NULL))
    ) STRICT;
    INSERT INTO session_hub_upload_jobs_new SELECT * FROM session_hub_upload_jobs;
    DROP TABLE session_hub_upload_jobs;
    ALTER TABLE session_hub_upload_jobs_new RENAME TO session_hub_upload_jobs;

    CREATE TABLE session_hub_takeover_jobs_new (
        cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id),
        author BLOB NOT NULL CHECK(length(author)=16),
        manifest_sha256 BLOB NOT NULL CHECK(length(manifest_sha256)=32),
        sealed_key BLOB NOT NULL CHECK(length(sealed_key) BETWEEN 80 AND 4096),
        phase TEXT NOT NULL CHECK(phase IN ('importing','taken','accepted','released','aborted')),
        job_state TEXT NOT NULL CHECK(job_state IN ('running','failed')),
        manifest_verified INTEGER NOT NULL DEFAULT 0 CHECK(manifest_verified IN (0,1)),
        failure_index INTEGER CHECK(failure_index IS NULL OR failure_index>=0),
        failure_code TEXT,
        failure_detail TEXT,
        accept_outcome TEXT,
        release_outcome TEXT
    ) STRICT;
    INSERT INTO session_hub_takeover_jobs_new SELECT * FROM session_hub_takeover_jobs;

    -- Rebuild the referencing table too so foreign keys stay valid throughout.
    CREATE TABLE session_archive_restore_links_new (
        cut_id BLOB PRIMARY KEY REFERENCES session_hub_takeover_jobs_new(cut_id) CHECK(length(cut_id)=16),
        archive_id BLOB NOT NULL CHECK(length(archive_id)=16),
        protection TEXT NOT NULL CHECK(protection IN ('account_keys','password')),
        ticket_fingerprint BLOB CHECK(length(ticket_fingerprint)=32),
        agent_id TEXT NOT NULL,
        participants_json TEXT NOT NULL CHECK(json_valid(participants_json)),
        CHECK((protection='password')=(ticket_fingerprint IS NOT NULL))
    ) STRICT;
    INSERT INTO session_archive_restore_links_new SELECT * FROM session_archive_restore_links;
    DROP TABLE session_archive_restore_links;
    DROP TABLE session_hub_takeover_jobs;
    ALTER TABLE session_hub_takeover_jobs_new RENAME TO session_hub_takeover_jobs;
    ALTER TABLE session_archive_restore_links_new RENAME TO session_archive_restore_links;
    CREATE INDEX session_archive_restore_by_archive ON session_archive_restore_links(archive_id);
    "#,
};

/// Local participant data and hub coordination are not owned by an enrollment.
/// Every table created for those purposes must be named here so all lifecycle
/// clears preserve it. Shared cloud/hub cut tables are handled row-by-row by
/// `clear_cloud_cut_coordination` instead.
pub(crate) const KEPT_LOCAL_SESSION_TABLES: &[&str] = &[
    "session_fragment_binds",
    "session_fragment_parts",
    "session_fragment_checkpoints",
    "session_fragment_move_records",
    "fragment_deletion_keys",
    "fragment_seeded_hub",
    "fragment_computer_boxes",
    session_history::ORIGINAL.records,
    session_history::ORIGINAL.offsets,
    session_history::ORIGINAL.floors,
    retention::DISCARDS_TABLE,
    session_history::ORIGINAL.index,
    "session_sequence_floors",
    "session_local_authority",
    "session_local_only_floors",
    "session_lost_prefixes",
    container_removal::TABLE,
    retention::MODULE_TRIMS_TABLE,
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
    "session_archive_jobs",
    "session_archive_records",
    "session_archive_restore_links",
    "session_archive_import_uploads",
    "session_history_generations",
    "session_live_generations",
    "session_cut_generations",
    "session_generation_wal_records",
    "session_generation_record_index",
    "session_generation_stream_offsets",
    "session_generation_stream_floors",
    "session_cut_stream_baselines",
    "session_cut_parts",
    "session_staged_live_revisions",
    "session_held_ranges",
    "session_unexplained_prefix_records",
    "session_container_records",
    "session_container_deletion_numbers",
    "session_staged_takeover_jobs",
    "session_staged_takeover_streams",
    "session_staged_archive_restore_links",
    "session_in_place_takeovers",
    "session_cut_owners",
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
    // Account clears retire observed proofs separately; an archive that has
    // not yet been compared is still local and survives.
    KEPT_LOCAL_SESSION_TABLES.contains(&table)
        || session_history::PRE_GENERATIONS.names().contains(&table)
        || table == crate::container_replacement::archive_restore::TABLE
}

pub(crate) fn is_route_cleared_cut_table(table: &str) -> bool {
    ROUTE_CLEARED_CUT_TABLES.contains(&table)
}

/// Raise every durable sequence floor before any of its cloud sources is
/// deleted. The fold journal belongs to engram-module; only its sequence field
/// is decoded here, and the other fields remain opaque to the store.
fn raise_sequence_floors(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let HistoryTables { records, .. } = resolve_history(conn, HistoryScope::AllLive)?;
    let heads = {
        let mut statement = conn.prepare(&format!(
            "SELECT session_ref,MAX(head) FROM (
                 SELECT session_ref,MAX(seq) AS head FROM {records} GROUP BY session_ref
                 UNION ALL
                 SELECT session_ref,uploaded_through AS head FROM writer_upload_watermarks
                 UNION ALL
                 SELECT session_ref,floor AS head FROM session_sequence_floors
             ) GROUP BY session_ref"
        ))?;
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
fn promote_pruned_floors(
    conn: &rusqlite::Connection,
    only: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    let HistoryTables {
        index,
        floors,
        records,
        ..
    } = resolve_history(conn, only.map_or(HistoryScope::AllLive, HistoryScope::Live))?;
    let candidates = {
        let mut statement = conn.prepare(&format!(
            "SELECT i.session_ref,i.stream,i.end_offset,i.sha_chaining,i.sha_tail
             FROM {index} i
             LEFT JOIN {floors} f
               ON f.session_ref=i.session_ref AND f.stream=i.stream
             WHERE i.end_offset>COALESCE(f.floor,0)
               AND (?1 IS NULL OR i.session_ref=?1)
               AND NOT EXISTS(
                   SELECT 1 FROM {records} w
                   WHERE w.session_ref=i.session_ref AND w.seq=i.seq
               )
             ORDER BY i.session_ref,i.stream,i.seq"
        ))?;
        let rows = statement
            .query_map([only], |row| {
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
        let recorded_loss = lost::record(conn, session, &stream, end)?;
        staged::note_clear_floor(conn, session, &stream, end, &chaining, &tail, recorded_loss)?;
        let floors = resolve_history(conn, HistoryScope::Live(session))?.floors;
        conn.execute(
            &format!(
                "INSERT INTO {insertion}
             ON CONFLICT({key}) DO UPDATE SET
               floor=excluded.floor,
               sha_chaining=excluded.sha_chaining,
               sha_tail=excluded.sha_tail
             WHERE excluded.floor>{target}.floor",
                insertion = floors.write()?.insert(
                    "session_ref,stream,floor,sha_chaining,sha_tail",
                    "?1,?2,?3,?4,?5"
                ),
                key = floors.write()?.key("stream"),
                target = floors.write()?.table
            ),
            params![session, stream, sql_u64(end)?, chaining, tail],
        )?;
    }
    Ok(())
}

/// Containers whose lease is being dropped need a durable local-ownership
/// marker. Handed-off containers are excluded; a staged receiver fence
/// defers the grant. A clear of one conversation also leaves
/// out a lease that another computer took over: that computer has the newer
/// history, so this one has to ask the cloud before it writes again.
fn record_dropped_lease_authority(
    conn: &rusqlite::Connection,
    only: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    grant_or_defer_local_authority(
        conn,
        "SELECT l.session_ref FROM lease_state l
         WHERE (?1 IS NULL OR (l.session_ref=?1 AND l.loss_cause IS NOT 'foreign_holder'))",
        [only],
    )
}

/// A staged receiver fence temporarily hides local authority that a lifecycle
/// event would otherwise grant. Keep that grant with the cut until it closes.
pub(crate) fn grant_or_defer_local_authority(
    conn: &rusqlite::Connection,
    eligible: &'static str,
    bindings: impl rusqlite::Params + Copy,
) -> rusqlite::Result<()> {
    let eligible = format!(
        "SELECT e.session_ref FROM ({eligible}) e
         WHERE NOT EXISTS (SELECT 1 FROM session_handed_off h WHERE h.session_ref=e.session_ref)"
    );
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO session_local_authority(session_ref)
         SELECT e.session_ref FROM ({eligible}) e WHERE NOT EXISTS (
            SELECT 1 FROM session_hub_receiver_fences f WHERE f.session_ref=e.session_ref)"
        ),
        bindings,
    )?;
    if session_history::generations_ready(conn)? {
        conn.execute(
            &format!(
                "UPDATE session_staged_live_revisions AS r SET authority_owed=1
             WHERE r.session_ref IN ({eligible}) AND EXISTS (
                 SELECT 1 FROM session_hub_receiver_fences f
                 WHERE f.cut_id=r.cut_id AND f.session_ref=r.session_ref)"
            ),
            bindings,
        )?;
    }
    Ok(())
}

fn grant_staged_authority_on_abort(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO session_local_authority(session_ref)
         SELECT r.session_ref FROM session_staged_live_revisions r
         WHERE r.cut_id=?1 AND r.authority_owed=1
           AND NOT EXISTS (SELECT 1 FROM session_handed_off h WHERE h.session_ref=r.session_ref)
           AND NOT EXISTS (SELECT 1 FROM session_hub_latches l WHERE l.session_ref=r.session_ref)",
        [cut],
    )?;
    Ok(())
}

/// Preserve the local sequence and stream history before deleting cloud rows.
/// All callers run this inside the same transaction as their clear.
pub(crate) fn preserve_local_session_state(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    preserve_local_history(conn, None)?;
    record_dropped_lease_authority(conn, None)?;
    crate::container_replacement::clear_replacements(conn, None, true)?;
    container_removal::hold_unfinished(conn)?;
    expire_unfinished_handoffs(conn, None)
}

/// `only` limits this to one conversation; `None` means all of them.
fn preserve_local_history(
    conn: &rusqlite::Connection,
    only: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    let HistoryTables { floors, .. } =
        resolve_history(conn, only.map_or(HistoryScope::AllLive, HistoryScope::Live))?;
    raise_sequence_floors(conn)?;
    promote_pruned_floors(conn, only)?;
    retention::lower_ends_to_arrived(conn, only)?;
    // The clear discards cloud confirmation, not the local read floor.
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream)
         SELECT session_ref,stream FROM {floors}
         WHERE floor>0 AND (?1 IS NULL OR session_ref=?1)"
        ),
        [only],
    )?;
    Ok(())
}

fn expire_unfinished_handoffs(
    conn: &rusqlite::Connection,
    only: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    // Remember the loss even if a later enrollment installs a lease row before
    // the handoff job resumes. The old cloud binding can only expire now.
    conn.execute(
        "UPDATE session_hub_handoff_progress SET state='expiring',failure_code=NULL
         WHERE state IN ('in_progress','failed') AND lease_term IS NOT NULL
           AND (?1 IS NULL OR session_ref=?1)",
        [only],
    )?;
    Ok(())
}

// Clear only cloud-route cuts. In the shared handed-off table a hub latch
// marks the rows that must survive without an enrollment.
const CLEAR_CLOUD_CUTS: &str = r#"
    DELETE FROM session_cut_cancelled_floors
        WHERE cut_id IN (SELECT cut_id FROM session_cuts WHERE route<>'hub');
    DELETE FROM session_cut_containers
        WHERE cut_id IN (SELECT cut_id FROM session_cuts WHERE route<>'hub');
    DELETE FROM session_released_cuts
        WHERE NOT EXISTS(
            SELECT 1 FROM session_cuts c
            WHERE c.cut_id=session_released_cuts.cut_id AND c.route='hub'
        );
    DELETE FROM session_handed_off
        WHERE NOT EXISTS(
            SELECT 1 FROM session_hub_latches l
            WHERE l.session_ref=session_handed_off.session_ref
        );
    DELETE FROM session_cuts WHERE route<>'hub';
"#;

pub(crate) const RETIRE_CLOUD_CUTS: Migration = Migration {
    version: 74,
    statements: CLEAR_CLOUD_CUTS,
};

pub(crate) fn clear_cloud_cut_coordination(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    crate::container_replacement::archive_restore::consume_observed(conn, None)?;
    conn.execute_batch(CLEAR_CLOUD_CUTS)
}

/// Purge completion uses the same session-table classification as backup wipe,
/// but does not delete the unrelated generation backup plane.
pub(crate) fn clear_cloud_session_bookkeeping(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for table in cloud_session_tables(conn)? {
        conn.execute(&format!("DELETE FROM \"{table}\""), [])?;
    }
    for table in BACKUP_WIPE_SESSION_TABLES {
        conn.execute(&format!("DELETE FROM \"{table}\""), [])?;
    }
    clear_cloud_cut_coordination(conn)
}

/// The tables that record, by conversation, what this computer has in the
/// cloud or was about to do there.
pub(crate) fn cloud_session_tables(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
    let mut tables = Vec::new();
    for table in module_tables(conn)? {
        if !is_kept_local_session_table(&table)
            && !is_route_cleared_cut_table(&table)
            && !BACKUP_WIPE_KEPT_TABLES.contains(&table.as_str())
            && !BACKUP_WIPE_PLANE_TABLES.contains(&table.as_str())
            && has_session_ref_column(conn, &table)?
        {
            tables.push(table);
        }
    }
    Ok(tables)
}

pub(crate) fn sessions_with_cloud_records(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<BTreeSet<[u8; 16]>> {
    let mut sessions = BTreeSet::new();
    for table in cloud_session_tables(conn)? {
        let mut query = conn.prepare(&format!("SELECT DISTINCT session_ref FROM \"{table}\""))?;
        for session in query.query_map([], |row| row.get::<_, Vec<u8>>(0))? {
            sessions.insert(fixed_bytes(session?, "invalid cloud record session")?);
        }
    }
    Ok(sessions)
}

/// Forget what this computer has of one conversation in the cloud, and keep
/// everything it holds itself. `held_here` is whether this computer may go on
/// writing it without asking the cloud first.
pub(crate) fn clear_cloud_records_of(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    held_here: bool,
) -> rusqlite::Result<()> {
    preserve_local_history(conn, Some(session))?;
    if held_here {
        record_dropped_lease_authority(conn, Some(session))?;
    }
    forget_cloud_records_of(conn, session)
}

fn forget_cloud_records_of(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    expire_unfinished_handoffs(conn, Some(session))?;
    for table in cloud_session_tables(conn)? {
        // A rebind may forget provisional records but only replacement
        // reconciliation may remove the fence that protects the local copy.
        if table == crate::container_replacement::TABLE {
            conn.execute(
                "UPDATE session_container_replacements SET deferred_wal_floor=0 WHERE session_ref=?1",
                [session],
            )?;
            continue;
        }
        conn.execute(
            &format!("DELETE FROM \"{table}\" WHERE session_ref=?1"),
            [session],
        )?;
    }
    Ok(())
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
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| raise_sequence_floor(conn, session, floor))
    }

    pub fn session_sequence_floor(&self, session: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            conn.query_row(
                "SELECT floor FROM session_sequence_floors WHERE session_ref=?1",
                params![session],
                |row| row.get::<_, i64>(0),
            )
            .optional()
        })
        .map(|floor| floor.unwrap_or(0) as u64)
    }

    pub fn mark_session_local_authority(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| mark_local_authority(conn, session))
    }

    /// Append under local authority without consulting the device lease. Check
    /// cut fences and record ownership in the same transaction as the append.
    pub fn append_session_local_record(
        &self,
        session: [u8; 16],
        stream: &str,
        from_offset: impl Into<Option<u64>>,
        payload_len: u64,
        frame: impl Fn(u64) -> Result<Vec<u8>, String>,
    ) -> Result<DoorAppend, EngramStoreError> {
        self.append_local_record(session, stream, from_offset, payload_len, frame, false)
    }

    /// Append on the strength of the accepted cut, not an old lease. If a
    /// bind installed new authority in the meantime, the door must try again.
    pub fn append_isolated_session_record(
        &self,
        session: [u8; 16],
        stream: &str,
        from_offset: impl Into<Option<u64>>,
        payload_len: u64,
        frame: impl Fn(u64) -> Result<Vec<u8>, String>,
    ) -> Result<DoorAppend, EngramStoreError> {
        self.append_local_record(session, stream, from_offset, payload_len, frame, true)
    }

    fn append_local_record(
        &self,
        session: [u8; 16],
        stream: &str,
        from_offset: impl Into<Option<u64>>,
        payload_len: u64,
        frame: impl Fn(u64) -> Result<Vec<u8>, String>,
        require_isolation: bool,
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
            if require_isolation && !old_container::exists(conn, session)? {
                return Ok(DoorAppend::AuthorityLapsed);
            }
            let append = append_record_conn(
                conn,
                session,
                stream,
                from_offset.into(),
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
        self.require_session_scope(session)?;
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
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| floor_is_local_only(conn, session, stream))
            .map_err(Into::into)
    }
}

use engram_core::{cut::CutItem, session_index::RunningSha256};

/// A held source range: its floor and the SHA-256 midstate there, the
/// `(seq, end)` boundary of every record above the floor, and, for a page
/// read, `bytes` of the requested slice. Every read checks the records it
/// covers against the record index, whose state at the end offset must
/// finish to the item digest.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub sealed_key: Option<Vec<u8>>,
    pub failure_code: Option<String>,
    pub failure_detail: Option<String>,
    pub release_outcome: Option<String>,
    pub handoff: BTreeMap<String, String>,
}

/// One file this computer still has to release on the hub.
#[derive(Debug, PartialEq, Eq)]
pub struct HubOutstandingDelete {
    pub cut_id: [u8; 16],
    /// `<sender>.<receiver>.<id>`, or `<cut id>/<index>` in rows that an older
    /// version wrote. No request can release those.
    pub name: String,
    pub chunk_token: String,
    pub complete: bool,
}

pub struct HubHandoffStep {
    pub cut_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub lease_term: Option<u64>,
}

pub struct HandedOffBindingCandidate {
    pub session_ref: [u8; 16],
    pub cut_id: [u8; 16],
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

fn archive_seal_replay(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    digest: [u8; 32],
    label_json: &str,
    ticket_fingerprint: Option<[u8; 32]>,
) -> rusqlite::Result<Option<CutOutcome>> {
    let Some(row) = cut_load(conn, id)? else {
        return Ok(None);
    };
    let matches = row.local
        && row.digest == digest
        && archives::archive_job(conn, id)?.is_some_and(|job| {
            job.label_json == label_json
                && job.protection.ticket_fingerprint() == ticket_fingerprint
        });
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
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    seq_head: u64,
    frozen_floor: Option<u64>,
    take: std::ops::Range<u64>,
) -> rusqlite::Result<Option<HubSourceRange>> {
    walk_source_range(conn, history, item, seq_head, frozen_floor, Some(take))
}

/// A stream's floor, with the SHA-256 state of its bytes `[0, floor)`.
struct FloorStart {
    floor: u64,
    boundary_seq: u64,
    chaining: [u8; 32],
    tail: Vec<u8>,
    at_floor: RunningSha256,
}

fn floor_start(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    seq_head: u64,
    frozen_floor: Option<u64>,
) -> rusqlite::Result<Option<FloorStart>> {
    let (floor, chaining, tail) =
        match retention::floor_state_in(conn, history, item.session_ref, &item.stream)? {
            Some((floor, chaining, tail)) => {
                (floor, fixed_bytes(chaining, "bad floor chaining")?, tail)
            }
            None => (0, RunningSha256::new().chaining_value(), Vec::new()),
        };
    let Some(at_floor) = RunningSha256::from_parts(chaining, &tail, floor) else {
        return Ok(None);
    };
    let frozen = frozen_floor.unwrap_or(floor);
    if frozen < floor
        || frozen > item.end_offset
        || seq_head >= i64::MAX as u64
        || (floor == 0 && chaining != RunningSha256::new().chaining_value())
    {
        return Ok(None);
    }
    let live = FloorStart {
        floor,
        boundary_seq: 0,
        chaining,
        tail,
        at_floor,
    };
    if frozen == floor {
        return Ok(Some(live));
    }
    let Some((boundary_seq, at_floor)) =
        index_checkpoint(conn, history, item, seq_head, &live, frozen)?
    else {
        return Ok(None);
    };
    Ok(Some(FloorStart {
        floor: frozen,
        boundary_seq,
        chaining: at_floor.chaining_value(),
        tail: at_floor.tail().to_vec(),
        at_floor,
    }))
}

/// The indexed SHA-256 state after the stream's bytes `[0, offset)`, with the
/// sequence of the record ending there (0 at the live floor).
fn index_checkpoint(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    seq_head: u64,
    start: &FloorStart,
    offset: u64,
) -> rusqlite::Result<Option<(u64, RunningSha256)>> {
    let HistoryTables { index, .. } = *history;
    if offset == start.floor {
        return Ok(Some((start.boundary_seq, start.at_floor.clone())));
    }
    let Some((seq, state, tail)): Option<(u64, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            &format!(
                "SELECT seq,sha_chaining,sha_tail FROM {index_seek}
             WHERE session_ref=?1 AND stream=?2 AND end_offset=?3 ORDER BY seq LIMIT 1",
                index_seek = index.indexed("")
            ),
            params![item.session_ref, item.stream, sql_u64(offset)?],
            |r| Ok((get_unsigned(r, 0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
    else {
        return Ok(None);
    };
    Ok(
        RunningSha256::from_parts(fixed_bytes(state, "bad record chaining")?, &tail, offset)
            .filter(|_| seq > start.boundary_seq && seq <= seq_head)
            .map(|state| (seq, state)),
    )
}

/// The range's boundaries from the record index alone, without reading any
/// payload: the floor and its midstate, then contiguous records up to the
/// item's end, whose indexed state must finish to the item digest. Payload
/// readers check each record they read against these index states.
fn index_source_range(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    seq_head: u64,
    frozen_floor: Option<u64>,
) -> rusqlite::Result<Option<HubSourceRange>> {
    let HistoryTables { index, .. } = *history;
    let Some(start) = floor_start(conn, history, item, seq_head, frozen_floor)? else {
        return Ok(None);
    };
    if !index_checkpoint(conn, history, item, seq_head, &start, item.end_offset)?
        .is_some_and(|(_, state)| state.finish() == item.digest)
    {
        return Ok(None);
    }
    let mut q = conn.prepare(&format!(
        "SELECT seq,start_offset,end_offset FROM {index_seek}
         WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND end_offset<=?4
         ORDER BY end_offset,seq",
        index_seek = index.indexed("")
    ))?;
    let mut rows = q.query(params![
        item.session_ref,
        item.stream,
        sql_u64(start.floor)?,
        sql_u64(item.end_offset)?
    ])?;
    let mut records = Vec::new();
    let (mut at, mut previous) = (start.floor, start.boundary_seq);
    while let Some(row) = rows.next()? {
        let (seq, from, end) = (
            get_unsigned::<u64>(row, 0)?,
            get_unsigned::<u64>(row, 1)?,
            get_unsigned::<u64>(row, 2)?,
        );
        if from != at || from >= end || seq <= previous || seq > seq_head {
            return Ok(None);
        }
        records.push((seq, end));
        (at, previous) = (end, seq);
    }
    if at != item.end_offset {
        return Ok(None);
    }
    Ok(Some(HubSourceRange {
        floor: start.floor,
        chaining: start.chaining,
        tail: start.tail,
        records,
        seq_head,
        bytes: Vec::new(),
    }))
}

/// Below this sequence, a payload that is missing here can be read from the
/// cloud. A fold watermark proves that, but only while no other computer has
/// gone on with the session in the same cloud enrollment.
///
/// It doesn't take a lease: a released, lapsed or not yet confirmed one says
/// nothing about records that are uploaded already. The reads that follow
/// check the cloud head's signer and every record against the local index.
fn owned_fold_floor(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<u64> {
    Ok(conn.query_row(
        "SELECT w.retention_floor FROM writer_fold_watermarks w
         JOIN lease_state l ON l.session_ref=w.session_ref
         WHERE w.session_ref=?1 AND l.classification_term IS NOT NULL
           AND (l.state IN ('active','inactive','uncertain','acquire_ambiguous','takeover_verify')
                OR (l.state='local_only' AND l.loss_cause='expired'))
           AND l.loss_cause IS NOT 'foreign_holder'
           AND NOT EXISTS (SELECT 1 FROM session_accepted_hub_imports a WHERE a.session_ref=w.session_ref)",
        params![session], |row| get_unsigned(row, 0),
    ).optional()?.unwrap_or(0))
}

/// Check the existence of payload rows without reading their bytes. Missing
/// rows must all be strictly below the confirmed fold's retention floor.
fn payloads_available(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    range: &HubSourceRange,
    fold_floor: u64,
) -> rusqlite::Result<bool> {
    let HistoryTables { index, records, .. } = *history;
    conn.query_row(
        &format!(
            "SELECT NOT EXISTS (SELECT 1 FROM {index_seek_i}
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
           AND i.seq>=?5 AND NOT EXISTS (SELECT 1 FROM {records} w
             WHERE w.session_ref=i.session_ref AND w.seq=i.seq))",
            index_seek_i = index.indexed(" i")
        ),
        params![
            item.session_ref,
            item.stream,
            sql_u64(range.floor)?,
            sql_u64(item.end_offset)?,
            sql_u64(fold_floor)?,
        ],
        |r| r.get(0),
    )
}

// A page can skip the first retained record, but not the proof that it
// starts at the frozen floor and follows the record that ended there.
fn index_starts_at_floor(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    seq_head: u64,
    origin: &FloorStart,
) -> rusqlite::Result<bool> {
    let HistoryTables { index, .. } = *history;
    let first = conn
        .query_row(
            &format!(
                "SELECT seq,start_offset FROM {index_seek}
             WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND end_offset<=?4
             ORDER BY end_offset,seq LIMIT 1",
                index_seek = index.indexed("")
            ),
            params![
                item.session_ref,
                item.stream,
                sql_u64(origin.floor)?,
                sql_u64(item.end_offset)?
            ],
            |r| Ok((get_unsigned::<u64>(r, 0)?, get_unsigned::<u64>(r, 1)?)),
        )
        .optional()?;
    Ok(first.is_some_and(|(seq, start)| {
        start == origin.floor && seq > origin.boundary_seq && seq <= seq_head
    }))
}

fn walk_source_range(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
    seq_head: u64,
    frozen_floor: Option<u64>,
    page: Option<std::ops::Range<u64>>,
) -> rusqlite::Result<Option<HubSourceRange>> {
    let HistoryTables { index, records, .. } = *history;
    let Some(origin) = floor_start(conn, history, item, seq_head, frozen_floor)? else {
        return Ok(None);
    };
    let checkpoint = |offset| index_checkpoint(conn, history, item, seq_head, &origin, offset);
    let floor = origin.floor;
    let mut range = HubSourceRange {
        floor,
        chaining: origin.chaining,
        tail: origin.tail.clone(),
        records: Vec::new(),
        seq_head,
        bytes: Vec::new(),
    };
    let mut through = item.end_offset;
    if let Some(page) = &page {
        if page.start > page.end
            || page.end > item.end_offset
            || !checkpoint(item.end_offset)?.is_some_and(|(_, state)| state.finish() == item.digest)
        {
            return Ok(None);
        }
        if origin.boundary_seq != 0
            && floor < item.end_offset
            && !index_starts_at_floor(conn, history, item, seq_head, &origin)?
        {
            return Ok(None);
        }
        if page.start < floor || page.is_empty() {
            return Ok(Some(range));
        }
        // Bound the joined BLOB scan at the last record the page can touch,
        // even if SQLite decides to buffer results before yielding rows.
        let last = conn
            .query_row(
                &format!(
                    "SELECT end_offset FROM {index_seek}
             WHERE session_ref=?1 AND stream=?2 AND end_offset>=?3 AND end_offset<=?4
             ORDER BY end_offset LIMIT 1",
                    index_seek = index.indexed("")
                ),
                params![
                    item.session_ref,
                    item.stream,
                    sql_u64(page.end)?,
                    sql_u64(through)?
                ],
                |r| get_unsigned(r, 0),
            )
            .optional()?;
        let Some(last) = last else { return Ok(None) };
        through = last;
    }
    // Order by the offset index, not by sequence: a sort over this join would
    // spool the payload BLOBs even when the caller only wants one page.
    let mut q = conn.prepare(&format!(
        "SELECT i.seq,i.start_offset,i.end_offset,w.bytes,i.sha_chaining,i.sha_tail
        FROM {index_seek_i} LEFT JOIN {records} w
            ON w.session_ref=i.session_ref AND w.seq=i.seq
        WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
        ORDER BY i.end_offset,i.seq",
        index_seek_i = index.indexed(" i")
    ))?;
    let from = page.as_ref().map_or(floor, |page| page.start);
    let mut rows = q.query(params![
        item.session_ref,
        item.stream,
        sql_u64(from)?,
        sql_u64(through)?
    ])?;
    let mut previous = origin.boundary_seq;
    let mut started = page.is_none();
    let mut hash = origin.at_floor.clone();
    while let Some(row) = rows.next()? {
        let (seq, start, end) = (
            get_unsigned::<u64>(row, 0)?,
            get_unsigned::<u64>(row, 1)?,
            get_unsigned::<u64>(row, 2)?,
        );
        let Some(raw) = row.get::<_, Option<Vec<u8>>>(3)? else {
            return Ok(None);
        };
        let Ok(record) = engram_core::session_index::parse_record_frame(&raw) else {
            return Ok(None);
        };
        if !started {
            if start < floor || start > from {
                return Ok(None);
            }
            // A page may start inside a record. Authenticate from that
            // record's indexed start, then compare the state at its end.
            let Some((seq, prefix)) = checkpoint(start)? else {
                return Ok(None);
            };
            previous = seq;
            hash = prefix;
            started = true;
        }
        if start != hash.len()
            || start >= end
            || seq <= previous
            || seq > seq_head
            || record.offset != start
            || record.stream != item.stream
            || record.payload.len() as u64 != end - start
        {
            return Ok(None);
        }
        hash.update(record.payload);
        let chained: Vec<u8> = row.get(4)?;
        let tail: Vec<u8> = row.get(5)?;
        if chained != hash.chaining_value() || tail != hash.tail() {
            return Ok(None);
        }
        previous = seq;
        if let Some(page) = &page {
            let from = start.max(page.start);
            let to = end.min(page.end);
            range
                .bytes
                .extend_from_slice(&record.payload[(from - start) as usize..(to - start) as usize]);
            if end >= page.end {
                break;
            }
        } else {
            range.records.push((seq, end));
        }
    }
    let verified = match page {
        Some(page) => range.bytes.len() as u64 == page.end - page.start,
        None => hash.len() == item.end_offset && hash.finish() == item.digest,
    };
    Ok(verified.then_some(range))
}

fn hub_floor_key(item: &CutItem) -> String {
    format!("{}/{}", cut_hex(&item.session_ref), item.stream)
}

impl CutRow {
    /// The floor supplied by the sealed or verified manifest, not the current local floor.
    pub fn hub_manifest_floor(&self, item: &CutItem) -> Result<u64, EngramStoreError> {
        self.hub_floors
            .get(&hub_floor_key(item))
            .copied()
            .ok_or_else(|| EngramStoreError::InvalidData("missing hub manifest floor".into()))
    }
}

/// The sequence head and floor a source cut froze for `item`.
fn frozen_source(row: &CutRow, item: &CutItem) -> Result<(u64, u64), EngramStoreError> {
    let seq_head = row
        .hub_seq_heads
        .get(&cut_hex(&item.session_ref))
        .copied()
        .ok_or_else(|| EngramStoreError::InvalidData("missing hub freeze sequence".into()))?;
    // A later lifecycle clear can promote the local floor over pruned
    // bytes. That must not silently shorten the source's sealed range.
    let floor = row.hub_manifest_floor(item)?;
    Ok((seq_head, floor))
}

fn stream_end(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &CutItem,
) -> rusqlite::Result<Option<u64>> {
    let HistoryTables { offsets, .. } = *history;
    conn.query_row(
        &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
        params![item.session_ref, item.stream],
        |r| get_unsigned(r, 0),
    )
    .optional()
}

enum SealDestination<'a> {
    Cloud,
    Hub([u8; 16], Option<&'a owner::CutOwner>),
    Archive(&'a ArchiveSealRequest<'a>),
}

impl EngramStore {
    /// Check the persisted route, not the cut kind. Archive and restore cuts
    /// also use the `hub` route; use `session_cut_kind` to dispatch cut methods.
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

    pub fn seal_owned_hub_session_cut(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        receiver: [u8; 16],
        owner: Option<&owner::CutOwner>,
    ) -> Result<SealSessionCut, EngramStoreError> {
        self.seal_cut(
            id,
            items,
            author,
            SealDestination::Hub(receiver, owner),
            None,
        )
        .map(|attempt| attempt.expect("an unhinted seal does not retry"))
    }

    /// Read each item's source range without loading indexed payloads, so the
    /// caller can size a hub move before sealing it.
    /// One read snapshot covers floors, heads and record boundaries. Items come
    /// back in manifest order (by session, then stream). An incomplete or stale
    /// request yields `None`; the ordinary seal checks report its refusal.
    pub fn hub_move_source_ranges(
        &self,
        items: &[CutItem],
    ) -> Result<Option<Vec<(CutItem, HubSourceRange)>>, EngramStoreError> {
        self.hub_move_source_ranges_at(items, &TransferStarts::new())
    }

    pub fn hub_move_source_ranges_at(
        &self,
        items: &[CutItem],
        starts: &TransferStarts,
    ) -> Result<Option<Vec<(CutItem, HubSourceRange)>>, EngramStoreError> {
        self.inner
            .with_read_snapshot(|conn| {
                let sessions: BTreeSet<_> = items.iter().map(|item| item.session_ref).collect();
                if handoff::check_live_seal(conn, items)?.is_some() {
                    return Ok(None);
                }
                let mut heads = BTreeMap::new();
                for session in sessions {
                    let history = resolve_history(conn, HistoryScope::Live(session))?;
                    let head: u64 =
                        conn.query_row(&history.wal_head_sql(), params![session], |r| {
                            get_unsigned(r, 0)
                        })?;
                    heads.insert(session, head);
                }
                let mut sorted: Vec<_> = items.iter().enumerate().collect();
                sorted.sort_by(|(_, a), (_, b)| {
                    (a.session_ref, &a.stream).cmp(&(b.session_ref, &b.stream))
                });
                let mut ranges = Vec::with_capacity(items.len());
                for (index, item) in sorted {
                    let history = resolve_history(conn, HistoryScope::Live(item.session_ref))?;
                    if stream_end(conn, &history, item)?.unwrap_or(0) != item.end_offset {
                        return Ok(None);
                    }
                    let Some(range) = index_source_range(
                        conn,
                        &history,
                        item,
                        heads[&item.session_ref],
                        starts.get(&index).map(|start| start.floor),
                    )?
                    else {
                        return Ok(None);
                    };
                    ranges.push((item.clone(), range));
                }
                Ok(Some(ranges))
            })
            .map_err(Into::into)
    }

    pub(crate) fn seal_cut_on_route(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        receiver: Option<[u8; 16]>,
    ) -> Result<SealSessionCut, EngramStoreError> {
        self.seal_cut(
            id,
            items,
            author,
            receiver.map_or(SealDestination::Cloud, |receiver| {
                SealDestination::Hub(receiver, None)
            }),
            None,
        )
        .map(|attempt| attempt.expect("an unhinted seal does not retry"))
    }

    /// Check an archive request against an existing cut before ticket lookup.
    /// An exact replay needs no live ticket; changes to the items, pinned label
    /// JSON or ticket fingerprint, or a different cut kind, return `id_reused`.
    pub fn replay_archive_seal(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        label_json: &str,
        ticket_fingerprint: Option<[u8; 32]>,
    ) -> Result<Option<SealSessionCut>, EngramStoreError> {
        let digest = engram_core::cut::items_digest(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.inner
            .with_conn(|conn| {
                archive_seal_replay(conn, id, digest, label_json, ticket_fingerprint)?
                    .map(|outcome| sealed_reply(conn, id, outcome))
                    .transpose()
            })
            .map_err(Into::into)
    }

    /// Apply hub seal checks and create a receiverless archive cut and writing
    /// job atomically. The caller validates protection and the pinned label
    /// JSON; no ticket handle enters the store. A replay returns the original
    /// cut, and a new cut cannot reserve another owner's archive ID.
    pub fn seal_archive_session_cut(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        request: &ArchiveSealRequest<'_>,
    ) -> Result<SealSessionCut, EngramStoreError> {
        self.seal_cut(id, items, author, SealDestination::Archive(request), None)
            .map(|attempt| attempt.expect("an unhinted seal does not retry"))
    }

    fn seal_cut(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        destination: SealDestination<'_>,
        selection: Option<TransferSelection<'_>>,
    ) -> Result<SealAttempt, EngramStoreError> {
        let encoded = engram_core::cut::encode_items(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        let digest = engram_core::cut::items_digest(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        let hub_route = !matches!(destination, SealDestination::Cloud);
        self.with_conn_fenced(|conn| {
            let refused = |outcome| Ok(Ok(SealSessionCut { outcome, cancelled_floors: Vec::new() }));
            let replay = match destination {
                SealDestination::Cloud => seal_replay(conn, id, digest, None)?,
                SealDestination::Hub(receiver, _) => {
                    if receiver == author {
                        return refused(CutOutcome::refused("invalid_request"));
                    }
                    seal_replay(conn, id, digest, Some(receiver))?
                }
                SealDestination::Archive(request) => archive_seal_replay(conn, id, digest, request.label_json, request.protection.ticket_fingerprint())?,
            };
            if let Some(outcome) = replay {
                return sealed_reply(conn, id, outcome).map(Ok);
            }
            if matches!(destination, SealDestination::Archive(_)) && archives::archive_id_owner(conn, id)?.is_some() {
                return refused(CutOutcome::refused("id_reused"));
            }
            if let Some(selected) = &selection {
                let invalid = selected.invalid(conn, items)?;
                if !invalid.is_empty() {
                    return Ok(Err(RetrySeal(invalid)));
                }
            }
            let sessions: std::collections::BTreeSet<_> = items.iter().map(|item| item.session_ref).collect();
            let mut hub_seq_heads = BTreeMap::new();
            let mut hub_floors = BTreeMap::new();
            let mut fold_floors = BTreeMap::new();
            let mut index_cloud_reads = BTreeSet::new();
            if hub_route {
                for &session in &sessions {
                    if let Some(code) = hub_writer_refusal(conn, session)? {
                        return refused(CutOutcome::refused(code));
                    }
                    // A cloud-route handoff can leave a latch without a hub latch.
                    if handed_off_cut(conn, session)?.is_some() {
                        return refused(CutOutcome::refused("container_handed_off"));
                    }
                }
                if let Some(refusal) = handoff::check_live_seal(conn, items)? {
                    return refused(refusal);
                }
            }
            for &session in &sessions {
                if retention::has_compaction_plan(conn, session)? {
                    return refused(CutOutcome::refused("cut_trim_in_flight"));
                }
                if retention::reserving_cuts(conn, session)?.len() >= 16 {
                    return refused(CutOutcome::refused("cut_reservations_full"));
                }
                if hub_route {
                    let history = resolve_history(conn, HistoryScope::Live(session))?;
                    let seq: u64 = conn.query_row(&history.wal_head_sql(), params![session], |r| get_unsigned(r, 0))?;
                    hub_seq_heads.insert(cut_hex(&session), seq);
                    // Without a cloud backup nothing can bring back a missing
                    // payload, so the cut has to be refused here.
                    if self.enrollment_generation.is_some() {
                        if sealed_cloud::uses_index_at_seal(conn, session)? {
                            index_cloud_reads.insert(session);
                        } else {
                            fold_floors.insert(session, owned_fold_floor(conn, session)?);
                        }
                    }
                }
            }
            for (index, item) in items.iter().enumerate() {
                let history = resolve_history(conn, HistoryScope::Live(item.session_ref))?;
                let end = stream_end(conn, &history, item)?;
                let fail = |code: &str| refused(CutOutcome::Refused { code: code.into(), session_ref: Some(item.session_ref), stream: Some(item.stream.clone()), end });
                if end.is_none() && (!hub_route || item.end_offset != 0) {
                    return fail("cut_item_unknown");
                }
                if end.unwrap_or(0) != item.end_offset {
                    return fail("cut_end_mismatch");
                }
                if hub_route {
                    // The receiver's module would refuse the stream, or go on
                    // without its older part, when this computer has given the
                    // Fonso away already.
                    if lost::lost_through(conn, item.session_ref, &item.stream)?.is_some() {
                        return fail("cut_history_lost");
                    }
                    if let Some((_, chaining, tail)) = retention::indexed_state(conn, item.session_ref, &item.stream, item.end_offset)? {
                        let indexed = RunningSha256::from_parts(fixed_bytes(chaining, "bad chaining")?, &tail, item.end_offset).ok_or_else(|| index_error("bad running hash"))?;
                        if indexed.finish() != item.digest {
                            return fail("cut_digest_mismatch");
                        }
                    }
                    let seq_head = hub_seq_heads[&cut_hex(&item.session_ref)];
                    let key = hub_floor_key(item);
                    let start = selection.as_ref().and_then(|selected| selected.starts.get(&index).map(|start| start.floor));
                    let Some(range) = index_source_range(conn, &history, item, seq_head, start)? else {
                        return fail("cut_range_not_local");
                    };
                    if selection.as_ref().is_some_and(|selected| !selected.matches_size(item, &range)) {
                        return Ok(Err(RetrySeal(Vec::new())));
                    }
                    if !index_cloud_reads.contains(&item.session_ref)
                        && !payloads_available(conn, &history, item, &range, fold_floors.get(&item.session_ref).copied().unwrap_or(0))? {
                        return fail("cut_range_not_local");
                    }
                    hub_floors.insert(key, range.floor);
                } else {
                    let Some((_, chaining, tail)) = retention::indexed_state(conn, item.session_ref, &item.stream, item.end_offset)? else { return fail("cut_item_unknown"); };
                    let running = RunningSha256::from_parts(fixed_bytes(chaining, "bad chaining")?, &tail, item.end_offset).ok_or_else(|| index_error("bad running hash"))?;
                    if running.finish() != item.digest {
                        return fail("cut_digest_mismatch");
                    }
                }
            }
            let row = CutRow { cut_id: id, items: encoded, digest, author, local: true, state: CutState::Pending, publish_sent: false, fenced: true, abort_requested: false, failure: None, handoff: BTreeMap::new(), takeover: BTreeMap::new(), handoff_started: false, archive_kept_copy: false, hub_seq_heads, hub_floors, hub_stream_indexes: BTreeMap::new() };
            cut_save(conn, &row)?;
            let owner = match destination {
                SealDestination::Cloud => None,
                SealDestination::Hub(receiver, owner) => {
                    conn.execute("UPDATE session_cuts SET route='hub',receiver=?2 WHERE cut_id=?1", params![id, receiver])?;
                    conn.execute("INSERT INTO session_hub_upload_jobs(cut_id,state,object_count) VALUES(?1,'queued',?2)", params![id, sql_u64(items.len() + 1)?])?;
                    set_hub_upload_pending(conn, id, true)?;
                    owner
                }
                SealDestination::Archive(request) => {
                    conn.execute("UPDATE session_cuts SET route='hub' WHERE cut_id=?1", params![id])?;
                    archives::insert_archive_job(conn, id, request)?;
                    request.owner
                }
            };
            if let Some(owner) = owner {
                owner::save(conn, id, owner)?;
            }
            for session in sessions {
                if hub_route {
                    session_history::bind_live_history(conn, id, session)?;
                    if index_cloud_reads.contains(&session) {
                        sealed_cloud::mark_index(conn, id, session)?;
                    }
                }
                conn.execute("INSERT INTO session_cut_containers(cut_id,session_ref) VALUES(?1,?2)", params![id,session])?;
            }
            let cancelled_floors = retention::cancel_unplanned_floors(conn, items)?;
            conn.execute("INSERT INTO session_cut_cancelled_floors(cut_id,data) VALUES(?1,?2)", params![id,serde_json::to_vec(&cancelled_floors).map_err(|e| index_error(&e.to_string()))?])?;
            Ok(Ok(SealSessionCut { outcome: CutOutcome::Row(row), cancelled_floors }))
        })
    }

    /// The upload's check of a sealed item: its boundaries and midstate from
    /// the record index, anchored to the digest at its end. Reads no payload,
    /// so it holds the store connection only briefly. A recovered floor's
    /// midstate is checked against the first retained record's indexed state
    /// when that record's payload is read. An empty range checks the recovered
    /// midstate directly against the item digest.
    pub fn verify_hub_source_range(
        &self,
        row: &CutRow,
        item: &CutItem,
    ) -> Result<Option<HubSourceRange>, EngramStoreError> {
        self.require_session_scope(item.session_ref)?;
        let (seq_head, floor) = frozen_source(row, item)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let history =
                    resolve_history(conn, HistoryScope::Cut(item.session_ref, row.cut_id))?;
                if !sealed_cloud::check_held_source(
                    conn,
                    &history,
                    row.cut_id,
                    item.session_ref,
                    &item.stream,
                    floor,
                    item.end_offset,
                )? {
                    return Ok(None);
                }
                index_source_range(conn, &history, item, seq_head, Some(floor))
            })
            .map_err(Into::into)
    }

    /// Reread a bounded piece of a verified source range. The
    /// boundaries and floor midstate come from `verify_hub_source_range`;
    /// each record read is hashed from the indexed state where it starts and
    /// must reach the indexed state where it ends, so damaged payload bytes
    /// fail here rather than at the receiver.
    pub fn read_hub_source_frame(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        range: HubFrameRange<'_>,
        take: std::ops::Range<u64>,
        fetch: impl FnOnce(&[u64]) -> Result<BTreeMap<u64, Vec<u8>>, HubSourceReadError>,
    ) -> Result<Vec<u8>, HubSourceReadError> {
        self.read_hub_source_frame_with_cloud_policy(
            session_ref,
            stream,
            range,
            take,
            |missing, _| fetch(missing),
        )
    }

    /// Fetch passes the cut's cloud read mode. Every fetched record must
    /// reproduce the frozen index, regardless of the mode.
    pub fn read_hub_source_frame_with_cloud_policy(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        range: HubFrameRange<'_>,
        take: std::ops::Range<u64>,
        fetch: impl FnOnce(
            &[u64],
            HubSourceCloudMode,
        ) -> Result<BTreeMap<u64, Vec<u8>>, HubSourceReadError>,
    ) -> Result<Vec<u8>, HubSourceReadError> {
        let HubFrameRange {
            cut_id,
            floor,
            chaining,
            tail,
            records,
        } = range;
        let end = records.last().map_or(floor, |&(_, end)| end);
        if take.start < floor || take.end > end || take.start > take.end {
            return Err(HubSourceReadError::Mismatch);
        }
        if take.is_empty() {
            let allowed = self.with_visible_hub_history(session_ref, |conn| {
                let history = resolve_history(conn, HistoryScope::Cut(session_ref, cut_id))?;
                sealed_cloud::check_held_source(
                    conn,
                    &history,
                    cut_id,
                    session_ref,
                    stream,
                    floor,
                    end,
                )
            })?;
            return if allowed {
                Ok(Vec::new())
            } else {
                Err(HubSourceReadError::Gone)
            };
        }
        let held = self.with_visible_hub_history(session_ref, |conn| {
            let history = resolve_history(conn, HistoryScope::Cut(session_ref, cut_id))?;
            if !sealed_cloud::check_held_source(
                conn,
                &history,
                cut_id,
                session_ref,
                stream,
                floor,
                end,
            )? {
                return Err(store_conflict("cut_range_not_local"));
            }
            let HistoryTables {
                index,
                records: wal,
                ..
            } = history;
            let first = records.partition_point(|&(_, end)| end <= take.start);
            let last = records.partition_point(|&(_, end)| end < take.end);
            let wanted = &records[first..=last];
            let start = first.checked_sub(1).map_or(floor, |i| records[i].1);
            let state = match first.checked_sub(1) {
                None => (chaining.to_vec(), tail.to_vec()),
                Some(previous) => {
                    let state = conn
                        .query_row(
                            &format!(
                                "SELECT sha_chaining,sha_tail FROM {index}
                             WHERE session_ref=?1 AND seq=?2"
                            ),
                            params![session_ref, sql_u64(records[previous].0)?],
                            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
                        )
                        .optional()?;
                    let Some(state) = state else {
                        return Ok(None);
                    };
                    state
                }
            };
            // One cursor for the whole frame: a lookup for each record
            // would hold the shared connection for thousands of queries
            // when the records are small.
            let mut q = conn.prepare(&format!(
                "SELECT i.seq,i.start_offset,i.end_offset,w.bytes,i.sha_chaining,i.sha_tail
                  FROM {index_seek_i}
                  LEFT JOIN {wal} w ON w.session_ref=i.session_ref AND w.seq=i.seq
                 WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
                 ORDER BY i.end_offset,i.seq",
                index_seek_i = index.indexed(" i")
            ))?;
            let mut found = q.query(params![
                session_ref,
                stream,
                sql_u64(start)?,
                sql_u64(records[last].1)?
            ])?;
            let mut rows = Vec::with_capacity(wanted.len());
            let mut at = start;
            while let Some(row) = found.next()? {
                let Some(&(seq, end)) = wanted.get(rows.len()) else {
                    break;
                };
                // Only a row that is exactly the frozen record counts. If
                // one is missing or changed, the list stays incomplete.
                if get_unsigned::<u64>(row, 0)? != seq
                    || get_unsigned::<u64>(row, 1)? != at
                    || get_unsigned::<u64>(row, 2)? != end
                {
                    continue;
                }
                let row = (
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                );
                rows.push((seq, end, row));
                at = end;
            }
            if rows.len() != wanted.len() {
                return Ok(None);
            }
            let policy = if rows.iter().any(|(_, _, (raw, _, _))| raw.is_none()) {
                sealed_cloud::fetch_policy(conn, cut_id, session_ref)?
            } else {
                sealed_cloud::FetchPolicy::LiveFloor(None)
            };
            Ok(Some((start, state, rows, policy)))
        })?;
        // Fetch and hash outside the store lock. Fetched records never enter the WAL.
        let Some((mut start, (chaining, tail), rows, policy)) = held else {
            return Err(HubSourceReadError::Mismatch);
        };
        let Some(mut hash) = <[u8; 32]>::try_from(chaining)
            .ok()
            .and_then(|chaining| RunningSha256::from_parts(chaining, &tail, start))
        else {
            return Err(HubSourceReadError::Mismatch);
        };
        let missing: Vec<_> = rows
            .iter()
            .filter_map(|(seq, _, (raw, _, _))| raw.is_none().then_some(*seq))
            .collect();
        if missing.iter().any(|&seq| !policy.permits(seq)) {
            return Err(HubSourceReadError::Gone);
        }
        let missing_error = |error| {
            if matches!(policy, sealed_cloud::FetchPolicy::Index)
                && matches!(
                    error,
                    HubSourceReadError::Mismatch | HubSourceReadError::Untrusted
                )
            {
                HubSourceReadError::Unavailable(
                    "the backup could not supply the exact frozen record".into(),
                )
            } else {
                error
            }
        };
        let mut fetched = if missing.is_empty() {
            BTreeMap::new()
        } else {
            fetch(&missing, policy.mode()).map_err(missing_error)?
        };
        let mut out = Vec::new();
        for (seq, end, (raw, chained, chained_tail)) in rows {
            let from_cloud = raw.is_none();
            let mismatch = || {
                if from_cloud {
                    missing_error(HubSourceReadError::Mismatch)
                } else {
                    HubSourceReadError::Mismatch
                }
            };
            let raw = raw
                .or_else(|| fetched.remove(&seq))
                .ok_or_else(|| match policy.mode() {
                    HubSourceCloudMode::Index => missing_error(HubSourceReadError::Mismatch),
                    _ => HubSourceReadError::Gone,
                })?;
            let Ok(record) = engram_core::session_index::parse_record_frame(&raw) else {
                return Err(mismatch());
            };
            if end <= start
                || record.stream != stream
                || record.offset != start
                || record.payload.len() as u64 != end - start
            {
                return Err(mismatch());
            }
            hash.update(record.payload);
            if chained != hash.chaining_value() || chained_tail != hash.tail() {
                return Err(mismatch());
            }
            let from = start.max(take.start);
            let to = end.min(take.end);
            out.extend_from_slice(&record.payload[(from - start) as usize..(to - start) as usize]);
            start = end;
        }
        if out.len() as u64 != take.end - take.start {
            return Err(HubSourceReadError::Mismatch);
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HubSourceCloudMode {
    /// The current local fold watermark is usable only with our own cloud head.
    LiveFloor,
    /// The first accept clear saved the cut's earlier fold watermark.
    SavedFloor,
    /// Only the frozen index proves which missing records may be read.
    Index,
}

#[derive(Debug, thiserror::Error)]
pub enum HubSourceReadError {
    #[error("source range is no longer available locally or in the cloud")]
    Gone,
    /// `Gone` for a known reason. The store itself can't tell; its caller asks
    /// `session_history_is_lost`.
    #[error("the source range was only in a cloud backup that has ended")]
    Lost,
    /// The cloud still has the range, but not for this computer.
    #[error("the source range is only in the cloud backup, and this computer was removed from it")]
    Removed,
    #[error("the session's signed cloud history failed its check")]
    Untrusted,
    #[error("source record disagrees with the frozen index")]
    Mismatch,
    #[error("cloud source read unavailable: {0}")]
    Unavailable(String),
    #[error(transparent)]
    Store(#[from] EngramStoreError),
}

/// What `read_hub_source_frame` needs from a verified range: its floor, the
/// SHA-256 midstate there, and each record's `(seq, end)` boundary.
#[derive(Clone, Copy)]
pub struct HubFrameRange<'a> {
    pub cut_id: [u8; 16],
    pub floor: u64,
    pub chaining: [u8; 32],
    pub tail: &'a [u8],
    pub records: &'a [(u64, u64)],
}

const HUB_UPLOADS_SQL: &str = "SELECT data FROM session_cuts INDEXED BY session_cuts_hub_work
    WHERE hub_work<>0 AND hub_work IN (1,3) ORDER BY cut_id";
// Start from indexed cuts, not from the delete table: held deletes remain work
// for the cut, but the loop cannot act on them until the uploader stops.
const HUB_DELETES_SQL: &str = "SELECT d.cut_id,d.name,d.chunk_token,d.complete
    FROM session_cuts AS c INDEXED BY session_cuts_hub_work
    CROSS JOIN session_hub_outstanding_deletes AS d ON d.cut_id=c.cut_id
    WHERE c.hub_work<>0 AND c.hub_work IN (2,3) AND d.held=0
    ORDER BY d.cut_id,d.name,d.chunk_token";

fn cut_rows(conn: &rusqlite::Connection, sql: &str) -> rusqlite::Result<Vec<CutRow>> {
    let mut q = conn.prepare(sql)?;
    let rows = q
        .query_map([], |r| {
            let data: Vec<u8> = r.get(0)?;
            serde_json::from_slice(&data).map_err(|e| index_error(&e.to_string()))
        })?
        .collect();
    rows
}

pub(crate) fn source_handoff_progress(
    conn: &rusqlite::Connection,
    id: [u8; 16],
) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut handoff_q = conn.prepare("SELECT session_ref,state,failure_code FROM session_hub_handoff_progress WHERE cut_id=?1 ORDER BY session_ref")?;
    let handoff = handoff_q
        .query_map(params![id], |r| {
            let session = r.get::<_, Vec<u8>>(0)?;
            let state: String = r.get(1)?;
            let code: Option<String> = r.get(2)?;
            Ok((
                cut_hex(&session),
                code.filter(|_| state == "failed")
                    .map_or(state, |v| format!("failed:{v}")),
            ))
        })?
        .collect();
    handoff
}

fn source_cut(conn: &rusqlite::Connection, row: CutRow) -> rusqlite::Result<Option<HubSourceCut>> {
    if !row.local {
        return Ok(None);
    }
    let Some(receiver) = cut_receiver(conn, row.cut_id)? else {
        return Ok(None);
    };
    let id = row.cut_id;
    let handoff = source_handoff_progress(conn, id)?;
    conn.query_row("SELECT state,objects,object_count,bytes,manifest_sha256,sealed_key,failure_code,failure_detail,release_outcome FROM session_hub_upload_jobs WHERE cut_id=?1", params![id], |r| {
        let hash = r.get::<_, Option<Vec<u8>>>(4)?;
        Ok(HubSourceCut {
            row, receiver, handoff, upload_state: r.get(0)?, objects: get_unsigned(r, 1)?, object_count: get_unsigned(r, 2)?, bytes: get_unsigned(r, 3)?,
            manifest_sha256: hash.map(|v| fixed_bytes(v, "bad hub manifest hash")).transpose()?,
            sealed_key: r.get(5)?,
            failure_code: r.get(6)?, failure_detail: r.get(7)?, release_outcome: r.get(8)?,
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

fn set_hub_upload_pending(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    pending: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE session_cuts SET hub_work=(hub_work & ~1) | ?2 WHERE cut_id=?1",
        params![id, pending],
    )?;
    Ok(())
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

pub(crate) fn drop_source_reservation(
    conn: &rusqlite::Connection,
    id: [u8; 16],
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_cut_containers WHERE cut_id=?1",
        params![id],
    )?;
    Ok(())
}

pub(crate) fn abort_source(
    conn: &rusqlite::Connection,
    row: &mut CutRow,
    held: bool,
) -> rusqlite::Result<()> {
    if row.abort_requested {
        return Ok(());
    }
    // Keep a failed cut marked failed after cleanup is requested, so
    // `cut.status` still reports why the upload failed to the agent-move
    // service (Agents and Projects) that started the move.
    if row.state != CutState::Failed {
        row.state = CutState::Aborted;
    }
    row.abort_requested = true;
    row.fenced = false;
    cut_save(conn, row)?;
    set_hub_upload_pending(conn, row.cut_id, false)?;
    drop_source_reservation(conn, row.cut_id)?;
    // Failure cleanup may already have deleted these tokens. Do not enqueue
    // them again or disturb any outstanding rows from that attempt.
    if row.state != CutState::Failed {
        queue_source_deletes(conn, row.cut_id, held)?;
    }
    Ok(())
}

/// Queue the release of an ended attempt's files and let a new one start.
fn requeue_source(conn: &rusqlite::Connection, id: [u8; 16], detail: &str) -> rusqlite::Result<()> {
    queue_source_deletes(conn, id, false)?;
    conn.execute(
        "DELETE FROM session_hub_object_tokens WHERE cut_id=?1",
        params![id],
    )?;
    conn.execute(
        "UPDATE session_hub_upload_jobs SET state='queued',objects=0,bytes=0,failure_detail=?2 WHERE cut_id=?1",
        params![id, detail],
    )?;
    Ok(())
}

fn fail_source(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    code: &str,
    detail: &str,
) -> rusqlite::Result<()> {
    let Some(mut row) = pending_source(conn, id)? else {
        return Ok(());
    };
    queue_source_deletes(conn, id, false)?;
    conn.execute(
        "UPDATE session_hub_upload_jobs SET state='failed',failure_code=?2,failure_detail=?3 WHERE cut_id=?1",
        params![id, code, detail],
    )?;
    row.state = CutState::Failed;
    row.fenced = false;
    cut_save(conn, &row)?;
    set_hub_upload_pending(conn, id, false)?;
    drop_source_reservation(conn, id)
}

impl EngramStore {
    pub fn cloud_session_cuts(&self) -> Result<Vec<CutRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                cut_rows(
                    conn,
                    "SELECT data FROM session_cuts WHERE route='cloud' ORDER BY cut_id",
                )
            })
            .map_err(Into::into)
    }

    pub fn pending_hub_source_cuts(&self) -> Result<Vec<HubSourceCut>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut sources = Vec::new();
                for row in cut_rows(conn, HUB_UPLOADS_SQL)? {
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

    /// Whether files of this cut's earlier attempts may still take up space on
    /// the hub.
    pub fn hub_source_owes_releases(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM session_hub_outstanding_deletes WHERE cut_id=?1)",
                    params![id],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }

    /// Queue the release of a partial attempt's files and let a new attempt
    /// start. Keep the cut pending and its history reserved. The new attempt
    /// writes under new names, so it does not wait for the old files to go.
    pub fn reset_hub_source_upload(
        &self,
        id: [u8; 16],
        detail: &str,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if pending_source(conn, id)?.is_some() {
                requeue_source(conn, id, detail)?;
            }
            Ok(())
        })
    }

    /// At a start no upload is running, so each one that had begun goes back
    /// into the queue. Its content key and file names were only in memory, and
    /// the next attempt makes new ones. An upload that had not begun, or that
    /// was waiting for its next attempt, stays as it is.
    pub fn recover_hub_source_uploads(&self) -> Result<(), EngramStoreError> {
        // Keep decode errors typed before the database wrapper turns them
        // into text. Returning the error still rolls back the fence and any
        // recovery changes in the transaction.
        let mut invalid = None;
        let result = self.with_conn_fenced(|conn| {
            let rows = cut_rows(conn, HUB_UPLOADS_SQL).inspect_err(|error| {
                if matches!(
                    error,
                    rusqlite::Error::ToSqlConversionFailure(_)
                        | rusqlite::Error::InvalidColumnType(..)
                ) {
                    invalid = Some(EngramStoreError::InvalidData(error.to_string()));
                }
            })?;
            for row in rows {
                let id = row.cut_id;
                let begun: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM session_hub_object_tokens WHERE cut_id=?1)",
                    params![id],
                    |row| row.get(0),
                )?;
                if begun {
                    requeue_source(conn, id, "restart recovery")?;
                }
            }
            conn.execute(
                "UPDATE session_hub_outstanding_deletes SET held=0 WHERE held=1",
                [],
            )?;
            Ok(())
        });
        invalid.map_or(result, Err)
    }

    pub fn fail_hub_source_upload(
        &self,
        id: [u8; 16],
        code: &str,
        detail: &str,
    ) -> Result<(), EngramStoreError> {
        self.with_cleanup_change(None, |conn| fail_source(conn, id, code, detail))
    }

    pub fn abort_hub_source(
        &self,
        id: [u8; 16],
        upload_live: bool,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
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
            if let Some(refusal) = latch_source(conn, &mut row, check_lease)? {
                return Ok(refusal);
            }
            Ok(CutOutcome::Row(row))
        })
    }

    pub fn release_hub_source(
        &self,
        id: [u8; 16],
        upload_live: bool,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
            let Some(mut row) = cut_load(conn, id)?.filter(|row| row.local) else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if !is_hub_cut(conn, id)? {
                return Ok(CutOutcome::refused("not_found"));
            }
            // Releasing a reservation must not decide who can write after a seal.
            if row.state == CutState::Published && !row.handoff_started {
                return Ok(CutOutcome::refused("cut_handoff_required"));
            }
            if row.state != CutState::Published {
                let held = upload_live && row.state == CutState::Pending;
                abort_source(conn, &mut row, held)?;
            } else if conn.execute(
                "UPDATE session_hub_upload_jobs SET release_outcome='published' WHERE cut_id=?1 AND release_outcome IS NULL",
                params![id],
            )? == 1 {
                drop_source_reservation(conn, id)?;
                queue_source_deletes(conn, id, false)?;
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
                lease_term: get_optional_unsigned(r, 2)?,
            }))?.collect();
            steps
        }).map_err(Into::into)
    }

    /// Source-side handoff latches in session key order after `after`.
    /// An aborted receiver import also latches writes, but gives away no
    /// authority. Callers recheck the selected cut under the session lane.
    pub fn handed_off_binding_candidates(
        &self,
        after: Option<[u8; 16]>,
        limit: u32,
    ) -> Result<Vec<HandedOffBindingCandidate>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut query = conn.prepare(
                    "SELECT l.session_ref,l.cut_id FROM session_handed_off l
                     WHERE l.session_ref > COALESCE(?1, X'')
                      AND NOT EXISTS (SELECT 1 FROM session_hub_takeover_jobs j WHERE j.cut_id=l.cut_id)
                       AND NOT EXISTS (SELECT 1 FROM session_staged_takeover_jobs j WHERE j.cut_id=l.cut_id)
                       AND NOT EXISTS (SELECT 1 FROM session_container_records c WHERE c.session_ref=l.session_ref)
                     ORDER BY l.session_ref LIMIT ?2",
                )?;
                let sessions = query
                    .query_map(params![after, limit], |row| {
                        Ok(HandedOffBindingCandidate {
                            session_ref: fixed_bytes(row.get(0)?, "bad handed-off session ref")?,
                            cut_id: fixed_bytes(row.get(1)?, "bad handoff cut id")?,
                        })
                    })?
                    .collect();
                sessions
            })
            .map_err(Into::into)
    }

    pub fn hub_handoff_pending(&self, step: &HubHandoffStep) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_hub_handoff_progress AS h
             JOIN session_handed_off AS l ON l.session_ref=h.session_ref AND l.cut_id=h.cut_id
             WHERE h.cut_id=?1 AND h.session_ref=?2 AND h.state IN ('in_progress','failed'))",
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
                // The current source latch, not the term at seal time, fences
                // local writes. A delayed job must not close a returned session.
                let closed = conn.execute(
                    "UPDATE lease_state SET state='local_only',acquire_id=NULL,renewal_deadline_unix_ms=NULL,loss_cause=?3,forced=0
                     WHERE session_ref=?1 AND EXISTS (SELECT 1 FROM session_handed_off WHERE session_ref=?1 AND cut_id=?2)",
                    params![step.session_ref, step.cut_id, if result == HubHandoffResult::TakenOver { "foreign_holder" } else { "expired" }],
                )?;
                if closed != 0 {
                    clear_session_authority_v3_rows(conn, Some(step.session_ref))?;
                }
            }
            Ok(())
        })
    }

    /// Record a file, named `<sender>.<receiver>.<id>`, before its first byte
    /// goes to the hub.
    pub fn record_hub_source_object(
        &self,
        id: [u8; 16],
        name: &str,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let token = hub_object_id(name)
                .ok_or_else(|| index_error("hub upload object has an invalid name"))?;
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
        key: &[u8],
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let Some(mut row) = pending_source(conn, id)? else { return Ok(false); };
            if conn.execute("UPDATE session_hub_upload_jobs SET manifest_sha256=?2,sealed_key=?3,failure_detail=NULL WHERE cut_id=?1 AND objects=object_count AND manifest_sha256 IS NULL", params![id,hash,key])? != 1 {
                return Err(index_error("hub upload cannot seal before every object completes"));
            }
            // `Published` is the shared store state for a completed source
            // manifest; the hub door renders it as `sealed`.
            row.state = CutState::Published;
            cut_save(conn, &row)?;
            set_hub_upload_pending(conn, id, false)?;
            Ok(true)
        })
    }

    pub fn hub_outstanding_deletes(&self) -> Result<Vec<HubOutstandingDelete>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut q = conn.prepare(HUB_DELETES_SQL)?;
                let deletes = q
                    .query_map([], |r| {
                        Ok(HubOutstandingDelete {
                            cut_id: fixed_bytes(r.get(0)?, "bad hub delete cut id")?,
                            name: r.get(1)?,
                            chunk_token: r.get(2)?,
                            complete: r.get(3)?,
                        })
                    })?
                    .collect();
                deletes
            })
            .map_err(Into::into)
    }

    pub fn hub_outstanding_delete_count(&self) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM session_hub_outstanding_deletes",
                    [],
                    |r| get_unsigned(r, 0),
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

    /// Only the fold/commit signer uses this set: hub reservations fence
    /// local retention and must never appear in a signed cloud commit.
    pub fn session_cloud_commit_reservations(
        &self,
        session: [u8; 16],
    ) -> Result<std::collections::BTreeSet<[u8; 16]>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| retention::cloud_commit_reservations(conn, session))
            .map_err(Into::into)
    }
}

pub(crate) fn local_hub_reservations(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Vec<[u8; 16]>> {
    let mut q = conn.prepare(
        "SELECT cut_id FROM session_cut_containers i JOIN session_cuts c USING(cut_id) WHERE i.session_ref=?1 AND c.route='hub'
         UNION SELECT cut_id FROM session_hub_receiver_reservations WHERE session_ref=?1",
    )?;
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
    local_prefixes: &[retention::LocalWalPrefix],
) -> rusqlite::Result<()> {
    if !crate::container_replacement::finished_cloud_copy(conn, session)? {
        return crate::container_replacement::defer_fold_pruning(conn, session, retention_floor);
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables {
        records,
        index,
        floors,
        ..
    } = history;
    let wal = records.write()?;
    if !local_session_schema_ready(conn)? {
        // Historical stores can complete an older fold before the hub schema
        // exists. That schema could not have installed a payload pin yet.
        conn.execute(
            &format!(
                "DELETE FROM {target} WHERE {generation}session_ref=?1 AND seq<?2",
                target = wal.table,
                generation = wal.filter(wal.table)
            ),
            params![session, sql_u64(retention_floor)?],
        )?;
        return Ok(());
    }
    // A pending hub cut covers every nonempty stream in its fenced container.
    // Only post-floor records belong to the cut; lower payloads may still be
    // pruned by ordinary folds. The upload commit saves the manifest hash and
    // sealed key, ending the payload pin without dropping the trim reservation.
    // An archive cut reads the same range while its file is being written,
    // so a writing archive job pins it the same way until the job ends.
    let archives: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='session_archive_jobs')",
        [],
        |r| r.get(0),
    )?;
    let pinning_cuts = if archives {
        "SELECT cut_id FROM session_hub_upload_jobs WHERE manifest_sha256 IS NULL AND state<>'failed'
         UNION ALL SELECT cut_id FROM session_archive_jobs WHERE state='writing'"
    } else {
        "SELECT cut_id FROM session_hub_upload_jobs WHERE manifest_sha256 IS NULL AND state<>'failed'"
    };
    let same_generation = if session_history::generations_ready(conn)? {
        format!(
            "AND COALESCE((SELECT generation_id FROM session_cut_generations b
            WHERE b.cut_id=i.cut_id AND b.session_ref=i.session_ref),0)={}",
            history.generation().sql_id().unwrap_or(0)
        )
    } else {
        String::new()
    };
    let keep_prefixes = if local_prefixes.is_empty() {
        String::new()
    } else {
        // The signed head cannot supply these records when a reader needs them.
        format!(
            "AND NOT EXISTS (
            SELECT 1 FROM {index} i JOIN json_each(?3) p
              ON i.stream=json_extract(p.value,'$.stream')
            WHERE i.session_ref=w.session_ref AND i.seq=w.seq
              AND i.end_offset>json_extract(p.value,'$.from')
              AND i.end_offset<=json_extract(p.value,'$.through')
        )"
        )
    };
    let mut prune = conn.prepare(&format!(
        "DELETE FROM {target} AS w WHERE {generation}w.session_ref=?1 AND w.seq<?2
        AND NOT EXISTS (SELECT 1 FROM session_hub_payload_pins p WHERE p.session_ref=w.session_ref)
        AND NOT EXISTS (
            SELECT 1 FROM session_cut_containers i
            JOIN {index} r ON r.session_ref=i.session_ref AND r.seq=w.seq
            LEFT JOIN {floors} f ON f.session_ref=r.session_ref AND f.stream=r.stream
            WHERE i.session_ref=w.session_ref AND i.cut_id IN ({pinning_cuts})
                 {same_generation}
                AND r.end_offset>COALESCE(f.floor,0)
         ) {keep_prefixes}",
        target = wal.table,
        generation = wal.filter("w")
    ))?;
    let floor = sql_u64(retention_floor)?;
    if local_prefixes.is_empty() {
        prune.execute(params![session, floor])?;
    } else {
        let prefixes = serde_json::to_string(local_prefixes)
            .map_err(|error| index_error(&error.to_string()))?;
        prune.execute(params![session, floor, prefixes])?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubTakeoverRequest {
    pub author: [u8; 16],
    pub manifest_sha256: [u8; 32],
    pub sealed_key: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HubTakeoverPhase {
    Importing,
    Taken,
    Accepted,
    Released,
    Aborted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubTakeoverFailure {
    pub index: Option<usize>,
    pub code: String,
    pub detail: Option<serde_json::Value>,
}

impl HubTakeoverFailure {
    pub fn retryable(&self) -> bool {
        Self::retryable_code(&self.code)
    }

    fn retryable_code(code: &str) -> bool {
        matches!(
            code,
            "unavailable" | "hub_unavailable" | "receiver_disk_full"
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubTakeover {
    pub id: [u8; 16],
    pub request: HubTakeoverRequest,
    pub receiver: [u8; 16],
    pub phase: HubTakeoverPhase,
    pub manifest_verified: bool,
    /// Verified items in hub object order, paired by index with `imported`.
    pub items: Vec<CutItem>,
    pub imported: Vec<bool>,
    pub failure: Option<HubTakeoverFailure>,
}

impl HubTakeover {
    /// A terminal failure cannot resume; running and retryable jobs can.
    pub fn incomplete_refusal(&self) -> &'static str {
        if self.failure.as_ref().is_some_and(|f| !f.retryable()) {
            "cut_takeover_closed"
        } else {
            "cut_takeover_incomplete"
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubManifestInstall {
    Ready,
    Closed,
    CompactionInFlight,
}

/// Local store coordinates from an authenticated hub manifest item.
pub struct HubImportItem<'a> {
    pub index: usize,
    pub session_ref: [u8; 16],
    pub stream: &'a str,
    pub end_offset: u64,
    pub digest: [u8; 32],
    pub floor: u64,
    pub chaining: [u8; 32],
    pub tail: &'a [u8],
    pub records: &'a [(u64, u64)],
    pub seq_head: u64,
}

pub(crate) fn cut_fence(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<([u8; 16], bool)>> {
    if let Some(id) = receiver_fence(conn, session)? {
        return Ok(Some((id, false)));
    }
    if let Some(id) = handed_off_cut(conn, session)? {
        return Ok(Some((id, true)));
    }
    let mut q = conn.prepare("SELECT c.data FROM session_cuts c JOIN session_cut_containers i ON i.cut_id=c.cut_id WHERE i.session_ref=?1 ORDER BY c.cut_id")?;
    for data in q.query_map(params![session], |r| r.get::<_, Vec<u8>>(0))? {
        let row: CutRow =
            serde_json::from_slice(&data?).map_err(|e| index_error(&e.to_string()))?;
        if row.fenced && matches!(row.state, CutState::Pending | CutState::Published) {
            return Ok(Some((row.cut_id, false)));
        }
    }
    Ok(None)
}

fn handed_off_cut(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<[u8; 16]>> {
    conn.query_row(
        "SELECT cut_id FROM session_handed_off WHERE session_ref=?1",
        params![session],
        |r| fixed_bytes(r.get(0)?, "bad cut latch"),
    )
    .optional()
}

fn receiver_fence(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<[u8; 16]>> {
    if !local_session_schema_ready(conn)? {
        return Ok(None);
    }
    let jobs = receiver_jobs(conn)?;
    conn.query_row(
        &format!(
            "SELECT f.cut_id FROM session_hub_receiver_fences f JOIN {jobs} j USING(cut_id)
         WHERE f.session_ref=?1 AND j.phase IN ('importing','taken') ORDER BY f.cut_id LIMIT 1"
        ),
        params![session],
        |r| fixed_bytes(r.get(0)?, "invalid takeover fence"),
    )
    .optional()
}

pub(crate) fn hub_writer_refusal(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<&'static str>> {
    if !local_session_schema_ready(conn)? {
        return Ok(None);
    }
    if receiver_fence(conn, session)?.is_some() {
        return Ok(Some("cut_pending_handoff"));
    }
    let handed_off: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_hub_latches WHERE session_ref=?1)",
        params![session],
        |r| r.get(0),
    )?;
    Ok(handed_off.then_some("container_handed_off"))
}

pub(crate) fn check_hub_writer(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<()> {
    match hub_writer_refusal(conn, session)? {
        Some(code) => Err(store_conflict(code)),
        None => Ok(()),
    }
}

fn takeover_live(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<bool> {
    let jobs = ReceiverMode::for_cut(conn, id)?.jobs();
    let running: bool = conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {jobs}
         WHERE cut_id=?1 AND phase='importing' AND job_state='running')"
        ),
        params![id],
        |r| r.get(0),
    )?;
    Ok(running && cut_load(conn, id)?.is_some_and(|row| !row.abort_requested))
}

/// Read takeover progress and the plaintext manifest hash. Only ordinary hub
/// callers request the stored author and sealed key; progress-only callers
/// receive zero placeholders without reading either field.
pub(crate) fn receiver_cut(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    read_hub_identity: bool,
) -> rusqlite::Result<Option<HubTakeover>> {
    let mode = ReceiverMode::for_cut(conn, id)?;
    let jobs = mode.jobs();
    let mut job = conn
        .query_row(
            &format!(
                "SELECT CASE WHEN ?2 THEN j.author ELSE zeroblob(16) END,
                j.manifest_sha256,CASE WHEN ?2 THEN j.sealed_key ELSE zeroblob(81) END,
                c.receiver,j.phase,j.manifest_verified,
                j.failure_index,j.failure_code,j.failure_detail
         FROM {jobs} j JOIN session_cuts c USING(cut_id) WHERE j.cut_id=?1"
            ),
            params![id, read_hub_identity],
            |r| {
                let failure = if let Some(code) = r.get::<_, Option<String>>(7)? {
                    let detail = r
                        .get::<_, Option<String>>(8)?
                        .map(|s| serde_json::from_str(&s))
                        .transpose()
                        .map_err(|e| index_error(&e.to_string()))?;
                    Some(HubTakeoverFailure {
                        index: get_optional_unsigned(r, 6)?,
                        code,
                        detail,
                    })
                } else {
                    None
                };
                Ok(HubTakeover {
                    id,
                    request: HubTakeoverRequest {
                        author: fixed_bytes(r.get(0)?, "invalid takeover author")?,
                        manifest_sha256: fixed_bytes(r.get(1)?, "invalid takeover manifest hash")?,
                        sealed_key: r.get(2)?,
                    },
                    receiver: fixed_bytes(r.get(3)?, "invalid takeover receiver")?,
                    phase: match r.get::<_, String>(4)?.as_str() {
                        "importing" => HubTakeoverPhase::Importing,
                        "taken" => HubTakeoverPhase::Taken,
                        "accepted" => HubTakeoverPhase::Accepted,
                        "released" => HubTakeoverPhase::Released,
                        "aborted" => HubTakeoverPhase::Aborted,
                        _ => return Err(index_error("invalid takeover phase")),
                    },
                    manifest_verified: r.get(5)?,
                    items: Vec::new(),
                    imported: Vec::new(),
                    failure,
                })
            },
        )
        .optional()?;
    if let Some(job) = &mut job {
        let streams = mode.streams();
        let mut q = conn.prepare(&format!(
            "SELECT state='imported' FROM {streams} WHERE cut_id=?1 ORDER BY object_index"
        ))?;
        job.imported = q
            .query_map(params![id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if job.manifest_verified {
            let row = cut_load(conn, id)?.ok_or_else(|| index_error("missing takeover cut"))?;
            job.items = cut_items(&row)?;
            // Older rows came from the source uploader's canonical cut order.
            // Keep the actual object order for newly installed manifests.
            if !row.hub_stream_indexes.is_empty() {
                job.items
                    .sort_by_key(|item| row.hub_stream_indexes.get(&hub_floor_key(item)).copied());
            }
            if job.items.len() != job.imported.len() {
                return Err(index_error("takeover stream count differs from manifest"));
            }
        }
    }
    Ok(job)
}

pub(crate) fn latest_receiver_stream_end(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    // Both hub moves and archive restores use receiver jobs. Acceptance
    // requires every manifest item to be imported. Import rejects replacing a
    // greater local end with a smaller one, so the greatest accepted end is
    // the end from the latest arrival. Do not rely on session_accepted_hub_imports:
    // lease verification can clear that marker without changing this stream.
    let jobs = receiver_jobs(conn)?;
    let mut query = conn.prepare(&format!(
        "SELECT c.data FROM {jobs} j JOIN session_cuts c USING(cut_id)
         WHERE j.manifest_verified=1 AND j.phase IN ('accepted','released')"
    ))?;
    let mut rows = query.query([])?;
    let mut latest = None;
    while let Some(row) = rows.next()? {
        let data: Vec<u8> = row.get(0)?;
        let cut = serde_json::from_slice(&data).map_err(|e| index_error(&e.to_string()))?;
        for item in cut_items(&cut)? {
            if item.session_ref == session && item.stream == stream {
                latest = latest.max(Some(item.end_offset));
            }
        }
    }
    Ok(latest)
}

/// The id that ends a file's name, `<sender>.<receiver>.<id>`.
fn hub_object_id(name: &str) -> Option<&str> {
    let mut parts = name.split('.');
    let (sender, receiver, id) = (parts.next()?, parts.next()?, parts.next()?);
    let machine = |id: &str| engram_core::wire_hex::decode::<16>(id).is_some();
    (parts.next().is_none()
        && machine(sender)
        && machine(receiver)
        && id.len() == 22
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
    .then_some(id)
}

/// Remember a downloaded file, which `cut.release` releases on the hub.
fn record_receipt(conn: &rusqlite::Connection, id: [u8; 16], name: &str) -> rusqlite::Result<()> {
    let token = hub_object_id(name).ok_or_else(|| store_conflict("verify_failed"))?;
    conn.execute(
        "INSERT INTO session_hub_object_receipts(cut_id,name,chunk_token) VALUES(?1,?2,?3)
         ON CONFLICT(cut_id,name) DO NOTHING",
        params![id, name, token],
    )?;
    Ok(())
}

fn drop_receiver_protections(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<()> {
    if session_history::generations_ready(conn)? {
        conn.execute(
            "DELETE FROM session_staged_live_revisions WHERE cut_id=?1",
            [id],
        )?;
    }
    for table in [
        "session_hub_receiver_fences",
        "session_hub_receiver_reservations",
        "session_hub_payload_pins",
    ] {
        conn.execute(&format!("DELETE FROM {table} WHERE cut_id=?1"), params![id])?;
    }
    Ok(())
}

fn parse_unindexed_wal_frame(
    raw: &[u8],
) -> rusqlite::Result<Option<engram_core::session_index::RecordFrame<'_>>> {
    use engram_core::session_index::{parse_record_frame, RECORD_MAGIC};

    // Older WAL rows can hold unframed bytes that are not part of a stream.
    // Once the magic is present, a malformed frame is conflicting history.
    if !raw.starts_with(RECORD_MAGIC) {
        return Ok(None);
    }
    parse_record_frame(raw)
        .map(Some)
        .map_err(|_| store_conflict("cut_import_conflict"))
}

fn visit_unindexed_wal(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    mut visit: impl FnMut(u64, engram_core::session_index::RecordFrame<'_>) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let HistoryTables { records, index, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    // Unindexed record frames still count as local stream history.
    let mut q = conn.prepare_cached(&format!(
        "SELECT w.seq,w.bytes FROM {records} w WHERE w.session_ref=?1
         AND CASE WHEN NOT EXISTS (SELECT 1 FROM {index} i WHERE i.session_ref=w.session_ref AND i.seq=w.seq)
             THEN substr(w.bytes,1,4)=?2 ELSE 0 END
         ORDER BY w.seq"
    ))?;
    let mut rows = q.query(params![session, engram_core::session_index::RECORD_MAGIC])?;
    while let Some(row) = rows.next()? {
        let raw: Vec<u8> = row.get(1)?;
        if let Some(frame) = parse_unindexed_wal_frame(&raw)? {
            visit(get_unsigned(row, 0)?, frame)?;
        }
    }
    Ok(())
}

/// Re-arm an importing takeover's retryable failure within the replay transaction.
pub(crate) fn resume_takeover(
    conn: &rusqlite::Connection,
    previous: HubTakeover,
) -> rusqlite::Result<HubTakeover> {
    let Some(failure) = previous
        .failure
        .as_ref()
        .filter(|failure| failure.retryable())
    else {
        return Ok(previous);
    };
    if previous.phase != HubTakeoverPhase::Importing {
        return Ok(previous);
    }
    let jobs = ReceiverMode::for_cut(conn, previous.id)?.jobs();
    if failure.code == "receiver_disk_full" {
        // Queue one retry without hiding the failure while space is still short.
        conn.execute(
            &format!("UPDATE {jobs} SET job_state='running' WHERE cut_id=?1"),
            params![previous.id],
        )?;
        return Ok(previous);
    }
    conn.execute(&format!("UPDATE {jobs} SET job_state='running',failure_index=NULL,failure_code=NULL,failure_detail=NULL WHERE cut_id=?1"), params![previous.id])?;
    Ok(HubTakeover {
        failure: None,
        ..previous
    })
}

/// Insert a new receiver cut and importing job in the caller's transaction.
/// The caller checks collisions and chooses the hub identity or restore sentinels.
pub(crate) fn insert_takeover(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    request: &HubTakeoverRequest,
    receiver: [u8; 16],
    mode: ReceiverMode,
) -> rusqlite::Result<()> {
    let row = CutRow {
        cut_id: id,
        items: engram_core::cut::encode_items(&[]).map_err(|e| index_error(&e.to_string()))?,
        digest: engram_core::cut::items_digest(&[]).map_err(|e| index_error(&e.to_string()))?,
        author: request.author,
        local: false,
        state: CutState::Pending,
        publish_sent: false,
        fenced: false,
        abort_requested: false,
        failure: None,
        handoff: BTreeMap::new(),
        takeover: BTreeMap::new(),
        handoff_started: false,
        archive_kept_copy: false,
        hub_seq_heads: BTreeMap::new(),
        hub_floors: BTreeMap::new(),
        hub_stream_indexes: BTreeMap::new(),
    };
    cut_save(conn, &row)?;
    conn.execute(
        "UPDATE session_cuts SET route='hub',receiver=?2 WHERE cut_id=?1",
        params![id, receiver],
    )?;
    let jobs = mode.jobs();
    conn.execute(
        &format!(
            "INSERT INTO {jobs}(cut_id,author,manifest_sha256,sealed_key,phase,job_state)
                  VALUES(?1,?2,?3,?4,'importing','running')"
        ),
        params![
            id,
            request.author,
            request.manifest_sha256,
            request.sealed_key
        ],
    )?;
    #[cfg(test)]
    if mode == ReceiverMode::InPlace {
        conn.execute(
            "INSERT INTO session_in_place_takeovers(cut_id) VALUES(?1)",
            [id],
        )?;
    }
    Ok(())
}

impl EngramStore {
    pub fn start_hub_takeover(
        &self,
        id: [u8; 16],
        request: &HubTakeoverRequest,
        receiver: [u8; 16],
    ) -> Result<HubTakeover, EngramStoreError> {
        self.start_hub_takeover_in_mode(id, request, receiver, ReceiverMode::Staged)
    }

    #[cfg(test)]
    pub(crate) fn start_in_place_hub_takeover(
        &self,
        id: [u8; 16],
        request: &HubTakeoverRequest,
        receiver: [u8; 16],
    ) -> Result<HubTakeover, EngramStoreError> {
        self.start_hub_takeover_in_mode(id, request, receiver, ReceiverMode::InPlace)
    }

    fn start_hub_takeover_in_mode(
        &self,
        id: [u8; 16],
        request: &HubTakeoverRequest,
        receiver: [u8; 16],
        mode: ReceiverMode,
    ) -> Result<HubTakeover, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if cut_load(conn, id)?.is_some() {
                if archives::session_cut_kind(conn, id)? != Some(SessionCutKind::Hub) {
                    return Err(store_conflict("id_reused"));
                }
                let previous =
                    receiver_cut(conn, id, true)?.ok_or_else(|| store_conflict("id_reused"))?;
                if previous.request != *request {
                    return Err(store_conflict("id_reused"));
                }
                return resume_takeover(conn, previous);
            }
            if request.author == receiver {
                return Err(store_conflict("invalid_request"));
            }
            insert_takeover(conn, id, request, receiver, mode)?;
            receiver_cut(conn, id, true)?.ok_or_else(|| index_error("missing new takeover"))
        })
    }

    /// Read shared takeover state. A restore's hub-only identity fields are
    /// placeholders; classify the cut before using them to access the hub.
    pub fn hub_takeover(&self, id: [u8; 16]) -> Result<Option<HubTakeover>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let read_identity =
                    archives::session_cut_kind(conn, id)? == Some(SessionCutKind::Hub);
                receiver_cut(conn, id, read_identity)
            })
            .map_err(Into::into)
    }

    /// A signature-verified cloud cut may clear cloud handoff latches. A hub
    /// latch can only be lifted by accepting a hub cut, not a delayed cloud move.
    pub fn accept_cut_containers(
        &self,
        items: &[CutItem],
    ) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let mut lifted = Vec::new();
            for item in items {
                if conn.execute(
                    "DELETE FROM session_handed_off WHERE session_ref=?1
                     AND NOT EXISTS (SELECT 1 FROM session_hub_latches WHERE session_ref=?1)",
                    params![item.session_ref],
                )? != 0
                {
                    lifted.push(item.session_ref);
                }
            }
            Ok(lifted)
        })
    }

    pub fn abort_hub_takeover(&self, id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
            let job = receiver_cut(conn, id, false)?.ok_or_else(|| store_conflict("not_found"))?;
            match job.phase {
                HubTakeoverPhase::Aborted => return Ok(()),
                HubTakeoverPhase::Accepted | HubTakeoverPhase::Released => {
                    return Err(store_conflict("cut_takeover_closed"));
                }
                HubTakeoverPhase::Importing | HubTakeoverPhase::Taken => {}
            }
            if ReceiverMode::for_cut(conn, id)? == ReceiverMode::Staged {
                conn.execute(
                    "UPDATE session_staged_takeover_jobs SET phase='aborted' WHERE cut_id=?1",
                    [id],
                )?;
                grant_staged_authority_on_abort(conn, id)?;
                return drop_receiver_protections(conn, id);
            }
            let imported = import::abort_imported_sessions(conn, &job)?;
            for &session in &imported.extended {
                if conn.execute(
                    "INSERT OR IGNORE INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
                    params![session, id],
                )? != 0
                {
                    // A cloud-only latch does not survive a cloud lifecycle clear.
                    conn.execute(
                        "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)
                         ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
                        params![session, id],
                    )?;
                }
            }
            conn.execute(
                "UPDATE session_hub_takeover_jobs SET phase='aborted' WHERE cut_id=?1",
                params![id],
            )?;
            drop_receiver_protections(conn, id)?;
            for &session in &imported.unextended {
                // The import can have brought back a part that was trimmed here and
                // in the cloud. A session that may be written again must then compare
                // itself with the cloud's copy first, as after an accepted import.
                if hub_writer_refusal(conn, session)?.is_none()
                    && import::floors_below_cloud(conn, session)?
                {
                    clear_cloud_records_of(conn, session, true)?;
                }
            }
            Ok(())
        })
    }

    /// Persist the first accept's lifted latches so a replay cannot lift a
    /// latch written by a later handoff of the same container.
    pub fn accept_hub_takeover(&self, id: [u8; 16]) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.accept_hub_takeover_with_account(id, || Ok(None))
    }

    /// Resolve the enrollment only for a new acceptance. A replay returns its
    /// saved outcome even if that enrollment can no longer be read.
    pub fn accept_hub_takeover_with_account(
        &self,
        id: [u8; 16],
        account: impl FnOnce() -> Result<Option<[u8; 16]>, String>,
    ) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
            let job = receiver_cut(conn, id, false)?.ok_or_else(|| store_conflict("not_found"))?;
            let mode = ReceiverMode::for_cut(conn, id)?;
            let jobs = mode.jobs();
            match job.phase {
                HubTakeoverPhase::Accepted | HubTakeoverPhase::Released => {
                    let saved: String = conn.query_row(
                        &format!("SELECT accept_outcome FROM {jobs} WHERE cut_id=?1"),
                        params![id], |r| r.get(0),
                    )?;
                    return serde_json::from_str(&saved).map_err(|e| index_error(&e.to_string()));
                }
                HubTakeoverPhase::Importing => {
                    if job.failure.as_ref().is_some_and(|f| f.code == "archive_ticket_unknown")
                        && archives::session_cut_kind(conn, id)? == Some(SessionCutKind::Restore)
                    {
                        return Err(store_conflict("archive_ticket_unknown"));
                    }
                    return Err(store_conflict(job.incomplete_refusal()));
                }
                HubTakeoverPhase::Aborted => return Err(store_conflict("cut_takeover_closed")),
                HubTakeoverPhase::Taken => {}
            }
            let sessions = job.items.iter().map(|item| item.session_ref).collect::<BTreeSet<_>>();
            let reset_record = mode == ReceiverMode::Staged || sessions.iter().try_fold(false, |found, &session| {
                Ok::<_, rusqlite::Error>(found || old_container::exists(conn, session)?)
            })?;
            let account = if reset_record { account().map_err(|error| index_error(&error))? } else { None };
            let row = cut_load(conn, id)?.ok_or_else(|| index_error("missing takeover cut"))?;
            if mode == ReceiverMode::Staged {
                staged::switch_live_generations(conn, &row, &job.items, &sessions, account)?;
                conn.execute("DELETE FROM session_staged_live_revisions WHERE cut_id=?1", [id])?;
            }
            let restore = archives::session_cut_kind(conn, id)? == Some(SessionCutKind::Restore);
            let mut lifted = Vec::new();
            for session in sessions {
                // The import left this out for streams that were whole here.
                if let Some(&head) = row.hub_seq_heads.get(&cut_hex(&session)) {
                    raise_sequence_floor(conn, session, head)?;
                }
                // The returned container no longer needs the old source job
                // to confirm release of its lease.
                conn.execute(
                    "UPDATE session_hub_handoff_progress SET state='released',failure_code=NULL
                     WHERE session_ref=?1 AND cut_id=(SELECT cut_id FROM session_hub_latches WHERE session_ref=?1)",
                    params![session],
                )?;
                if conn.execute("DELETE FROM session_handed_off WHERE session_ref=?1", params![session])? != 0 {
                    lifted.push(session);
                }
                // Other sealed cuts, and the other sessions in this handoff,
                // still need their own reservations.
                conn.execute(
                    "DELETE FROM session_cut_containers AS r WHERE r.session_ref=?1 AND EXISTS (
                       SELECT 1 FROM session_hub_latches l JOIN session_hub_handoff_progress h USING(cut_id,session_ref)
                       WHERE l.cut_id=r.cut_id AND l.session_ref=r.session_ref
                     )", params![session],
                )?;
                conn.execute("DELETE FROM session_hub_latches WHERE session_ref=?1", params![session])?;
                conn.execute(
                    "INSERT INTO session_accepted_hub_imports(session_ref,cut_id) VALUES(?1,?2)
                     ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
                    params![session, id],
                )?;
                crate::container_replacement::archive_restore::accept(conn, session, id, restore)?;
                // This computer has to look at the cloud's copy afresh before
                // it writes, and compare it with what the import brought back.
                if mode == ReceiverMode::InPlace && old_container::exists(conn, session)? {
                    old_container::reset(conn, id, session, account)?;
                }
                if mode == ReceiverMode::InPlace && import::floors_below_cloud(conn, session)? {
                    sealed_cloud::save_fold_floor(conn, session)?;
                    clear_cloud_records_of(conn, session, true)?;
                }
                mark_local_authority(conn, session)?;
            }
            conn.execute("DELETE FROM session_hub_receiver_fences WHERE cut_id=?1", params![id])?;
            let saved = serde_json::to_string(&lifted).map_err(|e| index_error(&e.to_string()))?;
            conn.execute(
                &format!("UPDATE {jobs} SET phase='accepted',accept_outcome=?2 WHERE cut_id=?1"),
                params![id, saved],
            )?;
            archives::mark_restore_spent(conn, id)?;
            Ok(lifted)
        })
    }

    pub fn release_hub_takeover(
        &self,
        id: [u8; 16],
    ) -> Result<ReleasedCutOutcome, EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
            let job = receiver_cut(conn, id, false)?.ok_or_else(|| store_conflict("not_found"))?;
            match job.phase {
                HubTakeoverPhase::Aborted => return Ok(ReleasedCutOutcome::Aborted),
                HubTakeoverPhase::Released => return Ok(ReleasedCutOutcome::Published),
                HubTakeoverPhase::Importing | HubTakeoverPhase::Taken => {
                    return Err(store_conflict(job.incomplete_refusal()));
                }
                HubTakeoverPhase::Accepted => {}
            }
            conn.execute(
                "INSERT OR IGNORE INTO session_hub_outstanding_deletes(cut_id,name,chunk_token,complete,held)
                 SELECT cut_id,name,chunk_token,1,0 FROM session_hub_object_receipts WHERE cut_id=?1",
                params![id],
            )?;
            drop_receiver_protections(conn, id)?;
            let jobs = ReceiverMode::for_cut(conn, id)?.jobs();
            conn.execute(
                &format!("UPDATE {jobs} SET phase='released',release_outcome='published' WHERE cut_id=?1"),
                params![id],
            )?;
            Ok(ReleasedCutOutcome::Published)
        })
    }

    pub fn running_hub_takeovers(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let jobs = receiver_jobs(conn)?;
            let mut q = conn.prepare(&format!("SELECT cut_id FROM {jobs}
                                      WHERE phase='importing' AND job_state='running' ORDER BY cut_id"))?;
            let rows = q.query_map([], |r| fixed_bytes(r.get(0)?, "invalid takeover id"))?.collect();
            rows
        }).map_err(Into::into)
    }

    pub fn hub_takeover_running(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| takeover_live(conn, id))
            .map_err(Into::into)
    }

    pub fn fail_hub_takeover(
        &self,
        id: [u8; 16],
        failure: &HubTakeoverFailure,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if takeover_live(conn, id)? {
                let jobs = ReceiverMode::for_cut(conn, id)?.jobs();
                conn.execute(&format!("UPDATE {jobs} SET job_state='failed',failure_index=?2,failure_code=?3,failure_detail=?4 WHERE cut_id=?1"), params![id, failure.index.map(sql_u64).transpose()?, failure.code, failure.detail.as_ref().map(serde_json::Value::to_string)])?;
            }
            Ok(())
        })
    }

    pub fn session_hub_writer_refusal(
        &self,
        session: [u8; 16],
    ) -> Result<Option<&'static str>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| hub_writer_refusal(conn, session))
            .map_err(Into::into)
    }

    /// The admission path uses this cut ID to recognize imported history it
    /// must leave intact while the source device holds the cloud lease.
    pub fn accepted_hub_import_cut(
        &self,
        session: [u8; 16],
    ) -> Result<Option<[u8; 16]>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT cut_id FROM session_accepted_hub_imports WHERE session_ref=?1",
                    params![session],
                    |row| fixed_bytes(row.get(0)?, "invalid accepted hub cut id"),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    /// Install verified items. A hub download also passes the manifest file's
    /// name, `<sender>.<receiver>.<id>`, and gets a receipt for it.
    pub fn install_hub_manifest<'a>(
        &self,
        id: [u8; 16],
        manifest: &[HubImportItem<'_>],
        name: impl Into<Option<&'a str>>,
    ) -> Result<HubManifestInstall, EngramStoreError> {
        let name = name.into();
        let items: Vec<_> = manifest
            .iter()
            .map(|i| CutItem {
                session_ref: i.session_ref,
                stream: i.stream.to_owned(),
                end_offset: i.end_offset,
                digest: i.digest,
            })
            .collect();
        let sessions: BTreeSet<_> = items.iter().map(|i| i.session_ref).collect();
        self.with_conn_fenced(|conn| {
            if !takeover_live(conn, id)? {
                return Ok(HubManifestInstall::Closed);
            }
            let job = receiver_cut(conn, id, false)?.ok_or_else(|| index_error("missing takeover"))?;
            if job.manifest_verified {
                if let Some(name) = name {
                    record_receipt(conn, id, name)?;
                }
                return Ok(HubManifestInstall::Ready);
            }
            let mode = receiver_mode::mode_for_install(conn, id, &sessions)?;
            let jobs = mode.jobs();
            let streams = mode.streams();
            for &session in &sessions {
                if retention::has_compaction_plan(conn, session)? {
                    return Ok(HubManifestInstall::CompactionInFlight);
                }
            }
            for &session in &sessions {
                if receiver_fence(conn, session)?.is_some_and(|other| other != id) {
                    return Err(store_conflict("cut_import_conflict"));
                }
                let HistoryTables { index, floors, offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
                let mut inventory = conn.prepare_cached(&format!(
                    "SELECT stream FROM {index} WHERE session_ref=?1
                     UNION SELECT stream FROM {floors} WHERE session_ref=?1 AND floor>0
                     UNION SELECT stream FROM {offsets} WHERE session_ref=?1 AND end_offset>0",
                ))?;
                for stream in inventory.query_map(params![session], |r| r.get::<_, String>(0))? {
                    let stream = stream?;
                    if !items.iter().any(|i| i.session_ref == session && i.stream == stream) {
                        return Err(store_conflict("cut_import_conflict"));
                    }
                }
                visit_unindexed_wal(conn, session, |_, frame| {
                    if !items.iter().any(|i| i.session_ref == session && i.stream == frame.stream) {
                        return Err(store_conflict("cut_import_conflict"));
                    }
                    Ok(())
                })?;
            }
            let mut row = cut_load(conn, id)?.ok_or_else(|| index_error("missing takeover cut"))?;
            row.items = engram_core::cut::encode_items(&items).map_err(|e| index_error(&e.to_string()))?;
            row.digest = engram_core::cut::items_digest(&items).map_err(|e| index_error(&e.to_string()))?;
            row.state = CutState::Published;
            for (item, cut_item) in manifest.iter().zip(&items) {
                row.hub_floors.insert(hub_floor_key(cut_item), item.floor);
                row.hub_stream_indexes.insert(hub_floor_key(cut_item), item.index);
                row.hub_seq_heads.insert(cut_hex(&item.session_ref), item.seq_head);
                conn.execute(&format!("INSERT INTO {streams}(cut_id,object_index,state) VALUES(?1,?2,'pending')"), params![id, sql_u64(item.index)?])?;
            }
            cut_save(conn, &row)?;
            if mode == ReceiverMode::InPlace {
                retention::cancel_unplanned_floors(conn, &items)?;
            }
            for session in sessions {
                match mode {
                    ReceiverMode::InPlace => session_history::bind_original_history(conn, id, session)?,
                    ReceiverMode::Staged => staged::bind_candidate(conn, id, session)?,
                }
                for table in ["session_hub_receiver_fences", "session_hub_receiver_reservations", "session_hub_payload_pins"] {
                    conn.execute(&format!("INSERT INTO {table}(cut_id,session_ref) VALUES(?1,?2)"), params![id, session])?;
                }
            }
            if let Some(name) = name {
                record_receipt(conn, id, name)?;
            }
            conn.execute(&format!("UPDATE {jobs} SET manifest_verified=1,phase=CASE WHEN ?2=0 THEN 'taken' ELSE phase END WHERE cut_id=?1"), params![id, sql_u64(items.len())?])?;
            Ok(HubManifestInstall::Ready)
        })
    }
}

fn io_import_error(error: std::io::Error) -> rusqlite::Error {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::InvalidData | ErrorKind::UnexpectedEof => store_conflict("verify_failed"),
        _ => index_error(&format!("hub takeover spool: {error}")),
    }
}

#[cfg(test)]
mod abort_tests;
#[cfg(test)]
mod chunk_tests;
#[cfg(test)]
mod frozen_floor_tests;
#[cfg(test)]
mod receiver_compat_tests;
#[cfg(test)]
mod source_read_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::StatementStatus;

    pub(super) struct TestStore(std::path::PathBuf);

    impl TestStore {
        pub(super) fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("engram-hub-work-{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        pub(super) fn descriptor(&self) -> StorageDescriptor {
            StorageDescriptor {
                module_id: "engram".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store_types::Isolation::Module,
                backend: cortexkit_store_types::StorageBackend::Sqlite {
                    path: self.0.join("store.db").to_string_lossy().into(),
                },
            }
        }
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cut_page_fetches_only_its_records_and_checks_boundaries() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        const SIZE: usize = 32 * 1024;
        const RECORDS: usize = 512;
        let dir = TestStore::new("cut-page-work");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let session = [1; 16];
        let stream = "reserved:mc";
        let mut sha = RunningSha256::new();
        for i in 0..RECORDS {
            let payload = vec![i as u8; SIZE];
            store
                .append_session_record(
                    session,
                    stream,
                    Some((i * SIZE) as u64),
                    SIZE as u64,
                    |offset| {
                        engram_core::session_index::encode_record_frame(stream, offset, &payload)
                            .map_err(|error| error.to_string())
                    },
                )
                .unwrap();
            sha.update(&payload);
        }
        let item = CutItem {
            session_ref: session,
            stream: stream.into(),
            end_offset: (RECORDS * SIZE) as u64,
            digest: sha.finish(),
        };
        rusqlite::Connection::open(dir.0.join("store.db")).and_then(|mut conn| {
            conn.execute_batch("BEGIN")?;
            // Opening a connection is lazy; load the schema before measuring a read.
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get::<_, i64>(0))?;
            let steps = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&steps);
            conn.progress_handler(100, Some(move || {
                count.fetch_add(100, Ordering::Relaxed);
                false
            }))?;
            let boundary = (20 * SIZE) as u64;
            let page = boundary - 8192..boundary + 8192;
            let out = read_source_range(&conn, &crate::session_history::original_for_test(&conn), &item, RECORDS as u64, Some(0), page)?.unwrap();
            conn.progress_handler(0, None::<fn() -> bool>)?;
            assert_eq!(out.bytes, [vec![19; 8192], vec![20; 8192]].concat());
            let steps = steps.load(Ordering::Relaxed);
            assert!(steps < 1000, "two records needed {steps} SQLite VM steps");

            let end = item.end_offset;
            assert!(read_source_range(&conn, &crate::session_history::original_for_test(&conn), &item, RECORDS as u64, Some(0), end..end)?.unwrap().bytes.is_empty());
            let (_, chaining, tail) = retention::indexed_state(&conn, session, stream, boundary)?.unwrap();
            conn.execute(
                &format!("INSERT INTO {floors}(session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5)", floors = crate::test_history_tables().floors),
                params![session, stream, sql_u64(boundary)?, chaining, tail],
            )?;
            conn.execute(&format!("DELETE FROM {records} WHERE session_ref=?1 AND seq<=20", records = crate::test_history_tables().records), params![session])?;
            let trimmed = read_source_range(&conn, &crate::session_history::original_for_test(&conn), &item, RECORDS as u64, Some(boundary), boundary..boundary+8192)?.unwrap();
            assert_eq!(trimmed.floor, boundary);
            assert_eq!(trimmed.bytes, vec![20; 8192]);
            let damaged = engram_core::session_index::encode_record_frame(stream, boundary, &vec![0; SIZE]).unwrap();
            conn.execute(&format!("UPDATE {records} SET bytes=?2 WHERE session_ref=?1 AND seq=21", records = crate::test_history_tables().records), params![session, damaged])?;
            assert!(read_source_range(&conn, &crate::session_history::original_for_test(&conn), &item, RECORDS as u64, Some(boundary), boundary..boundary+8192)?.is_none());
            conn.execute(&format!("DELETE FROM {records} WHERE session_ref=?1 AND seq=21", records = crate::test_history_tables().records), params![session])?;
            assert!(read_source_range(&conn, &crate::session_history::original_for_test(&conn), &item, RECORDS as u64, Some(boundary), boundary..boundary+8192)?.is_none());
            conn.execute_batch("COMMIT")
        }).unwrap();
    }

    #[test]
    fn sealed_key_scheme_migration_keeps_legacy_jobs_and_archive_links() {
        let dir = TestStore::new("sealed-key-scheme");
        let descriptor = dir.descriptor();
        let old_count = crate::MIGRATIONS.partition_point(|migration| migration.version < 76);
        let old =
            EngramStore::open_with_chain(&descriptor, &crate::MIGRATIONS[..old_count]).unwrap();
        let (source, receiver, archive) = ([1; 16], [2; 16], [3; 16]);
        assert!(matches!(
            old.seal_hub_session_cut(source, &[], [4; 16], [5; 16])
                .unwrap()
                .outcome,
            CutOutcome::Row(_)
        ));
        old.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_hub_upload_jobs SET objects=object_count WHERE cut_id=?1",
                params![source],
            )?;
            Ok(())
        })
        .unwrap();
        assert!(old
            .finish_hub_source_upload(source, [6; 32], &[7; 80])
            .unwrap());
        let legacy = HubTakeoverRequest {
            author: [4; 16],
            manifest_sha256: [8; 32],
            sealed_key: vec![9; 80],
        };
        old.with_conn_fenced(|conn| {
            use crate::session_history::tests::seed_legacy_takeover;
            seed_legacy_takeover(conn, receiver, &legacy, [5; 16])?;
            seed_legacy_takeover(conn, archive, &HubTakeoverRequest {
                author: [0; 16], manifest_sha256: [10; 32], sealed_key: vec![0; 80],
            }, [5; 16])?;
            conn.execute(
                "INSERT INTO session_archive_restore_links(cut_id,archive_id,protection,agent_id,participants_json)
                 VALUES(?1,?2,'account_keys','agent','[]')",
                params![archive, [11u8; 16]],
            )?;
            Ok(())
        }).unwrap();
        let before_source = old.hub_source_cut(source).unwrap().unwrap();
        drop(old);

        let upgraded = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            upgraded.hub_source_cut(source).unwrap().unwrap(),
            before_source
        );
        assert_eq!(
            upgraded.hub_takeover(receiver).unwrap().unwrap().request,
            legacy
        );
        upgraded.with_conn_fenced(|conn| {
            let link: (Vec<u8>, Vec<u8>, String) = conn.query_row(
                "SELECT l.archive_id,j.sealed_key,l.agent_id FROM session_archive_restore_links l
                 JOIN session_hub_takeover_jobs j USING(cut_id) WHERE l.cut_id=?1",
                params![archive],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            assert_eq!(link, (vec![11; 16], vec![0; 80], "agent".into()));
            let broken: i64 = conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
            assert_eq!(broken, 0);
            let index: String = conn.query_row(
                "SELECT tbl_name FROM sqlite_schema WHERE name='session_archive_restore_by_archive'",
                [], |r| r.get(0),
            )?;
            assert_eq!(index, "session_archive_restore_links");
            for (table, id) in [("session_hub_upload_jobs", source), ("session_hub_takeover_jobs", receiver)] {
                let mut update = conn.prepare(&format!("UPDATE {table} SET sealed_key=zeroblob(?1) WHERE cut_id=?2"))?;
                for n in [81, 4096] {
                    assert_eq!(update.execute(params![n, id])?, 1);
                }
                for n in [79, 4097] {
                    assert_eq!(update.execute(params![n, id]).unwrap_err().sqlite_error_code(), Some(rusqlite::ErrorCode::ConstraintViolation));
                }
            }
            Ok(())
        }).unwrap();
    }

    #[test]
    fn retired_cloud_cut_migration_preserves_hub_handoff_reads_and_reservation() {
        let dir = TestStore::new("retire-cloud-cut");
        let descriptor = dir.descriptor();
        let old_count = crate::MIGRATIONS.partition_point(|migration| migration.version < 74);
        let old =
            EngramStore::open_with_chain(&descriptor, &crate::MIGRATIONS[..old_count]).unwrap();
        let (cloud, hub, cloud_session, hub_session) = ([1; 16], [2; 16], [3; 16], [4; 16]);
        let item = |session_ref| {
            let stream = "reserved:mc";
            old.append_session_record(session_ref, stream, Some(0), 3, |offset| {
                engram_core::session_index::encode_record_frame(stream, offset, b"abc")
                    .map_err(|error| error.to_string())
            })
            .unwrap();
            let mut sha = RunningSha256::new();
            sha.update(b"abc");
            CutItem {
                session_ref,
                stream: stream.into(),
                end_offset: 3,
                digest: sha.finish(),
            }
        };
        let cloud_item = item(cloud_session);
        let hub_item = item(hub_session);
        let author = [5; 16];
        assert!(matches!(
            old.seal_session_cut(cloud, &[cloud_item], author).unwrap(),
            CutOutcome::Row(_)
        ));
        assert!(matches!(
            old.seal_hub_session_cut(hub, std::slice::from_ref(&hub_item), author, [6; 16])
                .unwrap()
                .outcome,
            CutOutcome::Row(_)
        ));
        old.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)",
                params![cloud_session, cloud],
            )?;
            retention::save_released_cut(conn, cloud, ReleasedCutOutcome::Published)?;
            conn.execute(
                "UPDATE session_hub_upload_jobs SET objects=object_count WHERE cut_id=?1",
                params![hub],
            )?;
            Ok(())
        })
        .unwrap();
        assert!(old
            .finish_hub_source_upload(hub, [7; 32], &[8; 80])
            .unwrap());
        assert!(matches!(
            old.start_hub_source_handoff(hub, false).unwrap(),
            CutOutcome::Row(_)
        ));
        let before = old.hub_source_cut(hub).unwrap().unwrap();
        assert_eq!(
            old.session_cut_fence(cloud_session).unwrap(),
            Some((cloud, true))
        );
        assert_eq!(
            old.session_cut_fence(hub_session).unwrap(),
            Some((hub, true))
        );
        assert_eq!(
            old.session_reserving_cuts(hub_session).unwrap(),
            BTreeSet::from([hub])
        );
        drop(old);

        let current = EngramStore::open(&descriptor).unwrap();
        assert!(
            current.session_cut(cloud).unwrap().is_none(),
            "cloud cut survived upgrade"
        );
        assert_eq!(current.session_cut_fence(cloud_session).unwrap(), None);
        assert_eq!(current.released_session_cut(cloud).unwrap(), None);
        let after = current.hub_source_cut(hub).unwrap().unwrap();
        assert_eq!(after, before);
        assert_eq!(
            current.session_cut_fence(hub_session).unwrap(),
            Some((hub, true))
        );
        assert_eq!(
            current.session_reserving_cuts(hub_session).unwrap(),
            BTreeSet::from([hub])
        );
        let range = current
            .verify_hub_source_range(&after.row, &hub_item)
            .unwrap()
            .unwrap();
        let bytes = current
            .read_hub_source_frame(
                hub_session,
                &hub_item.stream,
                HubFrameRange {
                    cut_id: after.row.cut_id,
                    floor: range.floor,
                    chaining: range.chaining,
                    tail: &range.tail,
                    records: &range.records,
                },
                0..3,
                |_| panic!("the migrated range is held locally"),
            )
            .unwrap();
        assert_eq!(bytes, b"abc");
        current
            .inner
            .with_conn(|conn| {
                for table in ["session_cut_cancelled_floors", "session_cut_containers"] {
                    let mut stmt = conn.prepare(&format!("SELECT cut_id FROM {table}"))?;
                    let ids = stmt
                        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    assert_eq!(ids, vec![hub.to_vec()], "{table}");
                }
                Ok(())
            })
            .unwrap();
    }

    const MOVE_BACK_CUT: [u8; 16] = [9; 16];
    const MOVE_BACK_SESSION: [u8; 16] = [7; 16];
    const MOVE_BACK_MANIFEST: &str =
        "01010101010101010101010101010101.02020202020202020202020202020202.manifest-of-this-cut__";
    const MOVE_BACK_STREAM: &str =
        "01010101010101010101010101010101.02020202020202020202020202020202.stream-0-of-this-cut__";
    const MOVE_BACK_PAYLOAD: &[u8] = b"returned";
    const MOVE_BACK_RECORDS: &[(u64, u64)] = &[(2, MOVE_BACK_PAYLOAD.len() as u64)];
    const LEGACY_WAL: &[u8] = b"unframed local history";

    fn move_back_fixture(name: &str) -> (TestStore, EngramStore, HubImportItem<'static>) {
        let dir = TestStore::new(name);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        store
            .start_in_place_hub_takeover(
                MOVE_BACK_CUT,
                &HubTakeoverRequest {
                    author: [1; 16],
                    manifest_sha256: [2; 32],
                    sealed_key: vec![3; 81],
                },
                [6; 16],
            )
            .unwrap();
        let mut digest = RunningSha256::new();
        digest.update(MOVE_BACK_PAYLOAD);
        let item = HubImportItem {
            index: 0,
            session_ref: MOVE_BACK_SESSION,
            stream: "stdout",
            end_offset: MOVE_BACK_PAYLOAD.len() as u64,
            digest: digest.finish(),
            floor: 0,
            chaining: RunningSha256::new().chaining_value(),
            tail: &[],
            records: MOVE_BACK_RECORDS,
            seq_head: 2,
        };
        (dir, store, item)
    }

    fn seed_move_back_wal(store: &EngramStore, raw: &[u8]) {
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    &format!(
                        "INSERT OR REPLACE INTO {records}(session_ref,seq,bytes) VALUES(?1,1,?2)",
                        records = crate::test_history_tables().records
                    ),
                    params![MOVE_BACK_SESSION, raw],
                )
            })
            .unwrap();
    }

    fn corrupt_move_back_record(item: &HubImportItem<'_>) -> Vec<u8> {
        let mut raw =
            engram_core::session_index::encode_record_frame(item.stream, 0, b"lost").unwrap();
        raw.truncate(raw.len() - 1);
        raw
    }

    fn assert_move_back_conflict(error: EngramStoreError) {
        assert!(
            matches!(&error, EngramStoreError::Conflict(conflict) if conflict.reason == "cut_import_conflict"),
            "expected cut_import_conflict, got {error}"
        );
    }

    #[test]
    fn move_back_manifest_ignores_only_unframed_wal() {
        let (_dir, store, item) = move_back_fixture("manifest-move-back-wal");
        let install = || {
            store.install_hub_manifest(
                MOVE_BACK_CUT,
                std::slice::from_ref(&item),
                MOVE_BACK_MANIFEST,
            )
        };

        seed_move_back_wal(&store, &corrupt_move_back_record(&item));
        assert_move_back_conflict(install().expect_err("corrupt frame must refuse the manifest"));

        seed_move_back_wal(&store, LEGACY_WAL);
        assert_eq!(
            install().expect("unframed WAL must not block manifest installation"),
            HubManifestInstall::Ready
        );
    }

    #[test]
    fn move_back_import_ignores_only_unframed_wal() {
        let (_dir, store, item) = move_back_fixture("import-move-back-wal");
        assert_eq!(
            store
                .install_hub_manifest(
                    MOVE_BACK_CUT,
                    std::slice::from_ref(&item),
                    MOVE_BACK_MANIFEST
                )
                .unwrap(),
            HubManifestInstall::Ready
        );

        // Seed after installing the manifest to exercise the separate import check.
        let import = || {
            store.import_hub_takeover_stream(MOVE_BACK_CUT, &item, MOVE_BACK_STREAM, 128, || {
                Ok(MOVE_BACK_PAYLOAD)
            })
        };
        seed_move_back_wal(&store, &corrupt_move_back_record(&item));
        assert_move_back_conflict(import().expect_err("corrupt frame must refuse stream import"));

        seed_move_back_wal(&store, LEGACY_WAL);
        assert!(import().expect("unframed WAL must not block stream import"));
        assert_eq!(
            store.hub_takeover(MOVE_BACK_CUT).unwrap().unwrap().imported,
            [true]
        );
        assert_eq!(
            store.read_session_wal(MOVE_BACK_SESSION, 1, 1).unwrap(),
            LEGACY_WAL
        );
    }

    fn assert_hub_work(store: &EngramStore) {
        store
            .inner
            .with_conn(|conn| {
                let mut q = conn.prepare(
                    "SELECT c.cut_id,c.route,c.data,c.hub_work,
                         EXISTS(SELECT 1 FROM session_hub_outstanding_deletes d WHERE d.cut_id=c.cut_id)
                     FROM session_cuts c",
                )?;
                let mut rows = q.query([])?;
                while let Some(row) = rows.next()? {
                    let id: Vec<u8> = row.get(0)?;
                    let route: String = row.get(1)?;
                    let cut: CutRow = serde_json::from_slice(row.get_ref(2)?.as_blob()?).unwrap();
                    let indexed: i64 = row.get(3)?;
                    let delete: bool = row.get(4)?;
                    let upload = route == "hub" && cut.local && cut.state == CutState::Pending && !cut.abort_requested;
                    assert_eq!(indexed, i64::from(upload) + 2 * i64::from(delete), "durable work for cut {}", cut_hex(&id));
                }
                Ok(())
            })
            .unwrap();
    }

    fn enqueue_test_delete(
        conn: &rusqlite::Connection,
        id: [u8; 16],
        held: bool,
    ) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO session_hub_outstanding_deletes(cut_id,name,chunk_token,complete,held)
             VALUES(?1,'manifest','1111111111111111111111',1,?2)",
            params![id, held],
        )?;
        Ok(())
    }

    fn query_work(store: &EngramStore, sql: &str) -> (i32, i32) {
        store
            .inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(sql)?;
                let mut rows = stmt.query([])?;
                while rows.next()?.is_some() {}
                drop(rows);
                Ok((
                    stmt.get_status(StatementStatus::VmStep),
                    stmt.get_status(StatementStatus::FullscanStep),
                ))
            })
            .unwrap()
    }

    #[test]
    fn s15_old_terminal_hub_cuts_add_no_periodic_sql_work() {
        let dir = TestStore::new("query");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let queries = [HUB_UPLOADS_SQL, HUB_DELETES_SQL];
        let idle = queries.map(|sql| query_work(&store, sql));

        let active = [255; 16];
        store
            .seal_hub_session_cut(active, &[], [1; 16], [2; 16])
            .unwrap();
        assert_hub_work(&store);
        store
            .inner
            .with_conn_fenced(|conn| enqueue_test_delete(conn, active, true))
            .unwrap();
        assert_hub_work(&store);
        assert!(store.hub_outstanding_deletes().unwrap().is_empty());
        store.unhold_hub_source_deletes(active).unwrap();
        assert_hub_work(&store);
        let busy = queries.map(|sql| query_work(&store, sql));

        for n in 0u128..256 {
            let id = n.to_be_bytes();
            store
                .seal_hub_session_cut(id, &[], [1; 16], [2; 16])
                .unwrap();
            assert_hub_work(&store);
            store.abort_hub_source(id, false).unwrap();
            assert_hub_work(&store);
            assert_eq!(
                store.session_cut(id).unwrap().unwrap().state,
                CutState::Aborted
            );
        }
        assert_eq!(
            queries.map(|sql| query_work(&store, sql)),
            busy,
            "(VM steps, full-scan steps) for busy upload and delete queries"
        );
        assert_eq!(busy.map(|(_, scans)| scans), [0, 0]);
        let uploads = store.pending_hub_source_cuts().unwrap();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].row.cut_id, active);
        let deletes = store.hub_outstanding_deletes().unwrap();
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].cut_id, active);
        store.complete_hub_outstanding_delete(&deletes[0]).unwrap();
        assert_hub_work(&store);
        store
            .fail_hub_source_upload(active, "cut_upload_interrupted", "restart recovery")
            .unwrap();
        assert_hub_work(&store);

        assert_eq!(
            queries.map(|sql| query_work(&store, sql)),
            idle,
            "(VM steps, full-scan steps) for idle upload and delete queries"
        );
        assert_eq!(idle.map(|(_, scans)| scans), [0, 0]);
        eprintln!("(VM steps, full-scan steps), upload and delete: idle {idle:?}, busy {busy:?}");
    }

    #[test]
    fn s15_backfills_only_outstanding_work_and_preserves_cut_rows() {
        let dir = TestStore::new("backfill");
        let descriptor = dir.descriptor();
        let version = HUB_WORK_MIGRATION.version;
        let legacy = EngramStore::open_with_chain(
            &descriptor,
            &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < version)],
        )
        .unwrap();
        let cases = [
            (CutState::Pending, "hub", true, false, None),
            (CutState::Pending, "hub", true, false, Some(true)),
            (CutState::Aborted, "hub", true, true, Some(false)),
            (CutState::Failed, "hub", true, false, None),
            (CutState::Published, "hub", true, false, None),
            (CutState::Pending, "hub", false, false, None),
            (CutState::Pending, "cloud", true, false, None),
            (CutState::Pending, "hub", true, true, Some(false)),
        ];
        let mut original = Vec::new();
        legacy
            .inner
            .with_conn_fenced(|conn| {
                for (n, (state, route, local, abort_requested, held)) in
                    cases.into_iter().enumerate()
                {
                    let id = (n as u128).to_be_bytes();
                    let row = CutRow {
                        cut_id: id,
                        items: engram_core::cut::encode_items(&[]).unwrap(),
                        digest: engram_core::cut::items_digest(&[]).unwrap(),
                        author: [1; 16],
                        local,
                        state,
                        publish_sent: false,
                        fenced: local && state == CutState::Pending && !abort_requested,
                        abort_requested,
                        failure: None,
                        handoff: BTreeMap::new(),
                        takeover: BTreeMap::new(),
                        handoff_started: false,
                        archive_kept_copy: false,
                        hub_seq_heads: BTreeMap::new(),
                        hub_floors: BTreeMap::new(),
                        hub_stream_indexes: BTreeMap::new(),
                    };
                    cut_save(conn, &row)?;
                    conn.execute(
                        "UPDATE session_cuts SET route=?2 WHERE cut_id=?1",
                        params![id, route],
                    )?;
                    if route == "hub" && local {
                        conn.execute(
                            "UPDATE session_cuts SET receiver=?2 WHERE cut_id=?1",
                            params![id, [2u8; 16]],
                        )?;
                        conn.execute(
                            "INSERT INTO session_hub_upload_jobs(cut_id,state) VALUES(?1,'queued')",
                            params![id],
                        )?;
                    }
                    if let Some(held) = held {
                        enqueue_test_delete(conn, id, held)?;
                    }
                    original.push((id, row));
                }
                Ok(())
            })
            .unwrap();
        drop(legacy);

        // The backfill preserves even route='cloud' rows; later migrations can remove them.
        let migrated = EngramStore::open_with_chain(
            &descriptor,
            &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version <= version)],
        )
        .unwrap();
        assert_hub_work(&migrated);
        for (id, row) in original {
            assert_eq!(migrated.session_cut(id).unwrap(), Some(row));
        }
        let uploads: Vec<_> = migrated
            .pending_hub_source_cuts()
            .unwrap()
            .into_iter()
            .map(|cut| cut.row.cut_id)
            .collect();
        assert_eq!(uploads, [0u128.to_be_bytes(), 1u128.to_be_bytes()]);
    }
}
