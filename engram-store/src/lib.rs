#![forbid(unsafe_code)]

//! engram's module-owned SQLite store, opened through cortexkit-store
//! (lease-guarded single writer, versioned migrations — the fleet
//! pattern; the module owns only its schema and queries).
//!
//! CIPHERTEXT DISCIPLINE: sensitive payload columns are envelope-sealed blobs.
//! This crate stores and returns opaque bytes; sealing and opening happen in
//! engram-core with keys this crate never sees. Plaintext columns contain only
//! non-secret bookkeeping: IDs, sequence numbers, states, timestamps, and GC
//! inventory metadata—never object bodies.
//!
//! Tables (one namespace, `engram`):
//! - `dedup_map_meta` / `dedup_map_chunks` — sealed, chunked digest→object cache.
//! - `restore_journal` — the §9 restore-transaction rows: one row per
//!   (restore_id, entry_id) carrying the durable state machine
//!   (PREPARED → INSTALLED → VALIDATED_OFFLINE → SEEDED → COMMITTED |
//!   ROLLED_BACK).
//! - `lease_state` — the §16.2 durable lease-state row per session
//!   (state, classification, last token hash, in-flight acquire_id —
//!   persisted BEFORE the corresponding network call, gate-4 S3).
//! - `rotation_wal` — a non-secret derivation seed plus the public signed
//!   KEY_ROTATE intent; BMKs and recovery codes are never stored here.
//! - `generation_seq_watermark` — the durable high-water mark reserved before
//!   signing a generation, independent of generation-ledger row retention.
//! - `descriptor_rejection_latch` — the durable count of fleet captures that
//!   met a rejected module descriptor and the newest generation that carried
//!   such a module forward; `descriptor_rejection_modules` keeps the latest
//!   module-level reasons. (Created as `capture_refusal_*` by migration 22,
//!   when a rejected descriptor refused the whole capture; renamed by 52.)

use cortexkit_store::{open_sqlite, Migration, SqliteStore, StoreError};
use cortexkit_store_types::StorageDescriptor;
use rusqlite::{params, types::Type, OptionalExtension};
use std::collections::BTreeMap;

mod retention;
pub use retention::*;

const NS: &str = "engram";
// Published generation manifests use the v1 whole-object encoding on the wire.
const GENERATION_ENCODING_ID: u8 = 1;
// Bound outstanding enrollment secrets while allowing concurrent ceremonies.
const MAX_ACTIVE_ENROLLMENT_CHALLENGES: i64 = 4;

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn fixed_bytes<const N: usize>(value: Vec<u8>, label: &str) -> Result<[u8; N], rusqlite::Error> {
    value.try_into().map_err(|_| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(label)))
    })
}

fn invalid_fold_data(message: &str) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(message)))
}

/// A refused mutation of an immutable binding or a state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("store conflict: {reason}")]
pub struct StoreConflict {
    pub reason: &'static str,
}

fn store_conflict(reason: &'static str) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreConflict { reason }))
}

fn find_conflict(mut error: &(dyn std::error::Error + 'static)) -> Option<StoreConflict> {
    loop {
        if let Some(conflict) = error.downcast_ref::<StoreConflict>() {
            return Some(*conflict);
        }
        if let Some(rusqlite::Error::ToSqlConversionFailure(cause)) =
            error.downcast_ref::<rusqlite::Error>()
        {
            if let Some(conflict) = cause.downcast_ref::<StoreConflict>() {
                return Some(*conflict);
            }
        }
        error = error.source()?;
    }
}

fn put_fold_bytes(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    bytes: &[u8],
) -> Result<(), rusqlite::Error> {
    let changed = conn.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)
         ON CONFLICT(session_ref) DO UPDATE SET
         cas_sent=CASE WHEN pending_fold IS NULL THEN 0 ELSE cas_sent END,
         pending_fold=excluded.pending_fold
         WHERE pending_fold IS NULL OR pending_fold=excluded.pending_fold",
        params![session_ref, bytes],
    )?;
    if changed != 1 {
        return Err(store_conflict("pending fold cannot be replaced"));
    }
    Ok(())
}

fn decode_capture_skips(bytes: Vec<u8>) -> Result<Vec<GenerationCaptureSkip>, rusqlite::Error> {
    serde_json::from_slice(&bytes)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(10, Type::Blob, Box::new(error)))
}

fn decode_entry_references(bytes: Vec<u8>) -> Result<BTreeMap<String, u64>, rusqlite::Error> {
    serde_json::from_slice(&bytes)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(14, Type::Blob, Box::new(error)))
}

fn sql_u64<T: TryInto<i64>>(value: T) -> Result<i64, rusqlite::Error>
where
    T::Error: std::error::Error + Send + Sync + 'static,
{
    value
        .try_into()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

// Payload pruning must not rewind either the allocator or the admission head.
const SESSION_WAL_HEAD_SQL: &str = "SELECT MAX(COALESCE((SELECT MAX(seq) FROM session_wal_records WHERE session_ref=?1),0),COALESCE((SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1),0))";

const GENERATION_COLUMNS: &str = "device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy, entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json, created_at, published, generation_closure_objects, generation_closure_entries_json, reused_objects, new_objects, new_bytes, generation_entry_new_json";

fn decode_generation(r: &rusqlite::Row<'_>) -> Result<GenerationRow, rusqlite::Error> {
    Ok(GenerationRow {
        device_seq: r.get(0)?,
        pub_id: fixed_bytes(r.get(1)?, "generation pub_id must be 16 bytes")?,
        commit_hash: fixed_bytes(r.get(2)?, "generation hash must be 32 bytes")?,
        manifest_object_id: fixed_bytes(r.get(3)?, "generation manifest id must be 16 bytes")?,
        key_epoch: r.get(4)?,
        chunk_policy: ChunkPolicy::parse(&r.get::<_, String>(5)?)?,
        entry_count: r.get(6)?,
        staged_bytes: r.get(7)?,
        uploaded_bytes: r.get(8)?,
        uploaded_objects: r.get(9)?,
        capture_skips: r
            .get::<_, Option<Vec<u8>>>(10)?
            .map(decode_capture_skips)
            .transpose()?,
        created_at: r.get(11)?,
        published: r.get(12)?,
        generation_closure_objects: r.get(13)?,
        generation_closure_entries: r
            .get::<_, Option<Vec<u8>>>(14)?
            .map(decode_entry_references)
            .transpose()?,
        reused_objects: r.get(15)?,
        new_objects: r.get(16)?,
        new_bytes: r.get(17)?,
        entry_new: r
            .get::<_, Option<Vec<u8>>>(18)?
            .map(decode_generation_entry_new)
            .transpose()?,
    })
}

fn decode_generation_entry_new(
    bytes: Vec<u8>,
) -> Result<BTreeMap<String, GenerationEntryNew>, rusqlite::Error> {
    serde_json::from_slice(&bytes)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(18, Type::Blob, Box::new(error)))
}

/// Prefix owning the tables `cortexkit-store` maintains for itself: the
/// migration ledger (clearing it would re-run every migration) and the lease
/// fence. Matching on OWNERSHIP rather than on a list of names is what keeps
/// this correct across a wrapper upgrade -- the first version named
/// `cortexkit_lease`, a table that does not exist, while the real fence is
/// `cortexkit_fence`, so the clearer was emptying a store-owned table and
/// nothing said so.
///
/// `unenroll_keep_set_is_exactly_the_store_owned_tables` reds if this widens,
/// because widening it is how account state survives an unenrolment with no
/// error anywhere -- the silent failure the derivation removed, wearing a
/// different name.
const STORE_OWNED_TABLE_PREFIX: &str = "cortexkit_";

/// The one account-scoped row that is RESET rather than removed. The generation
/// allocator is a floor, not a row set: a fresh enrolment starts at sequence 1,
/// and leaving the previous account's high-water mark behind would make the
/// first generation's signed identity depend on a history the new account does
/// not have.
const UNENROLL_FLOORED_TABLE: &str = "generation_seq_watermark";

/// Tables holding session-cut state that is only meaningful while the cloud
/// account exists, cleared when a purge completes. Listed child-first:
/// `session_cut_containers` references `session_cuts`.
const CUT_COORDINATION_TABLES: [&str; 5] = [
    "session_cut_cancelled_floors",
    "session_released_cuts",
    "session_cut_containers",
    "session_handed_off",
    "session_cuts",
];

/// The daemon half of the backup wipe keeps these tables untouched: the
/// enrollment and key-rotation intents, the restore journal, the verify
/// history, the capture-attempt gauge and the account's purge markers. Agent
/// sync and device streams have no tables in this store. The generation
/// allocator row is kept but reset; see `wipe_backup_plane_rows`. The
/// pending-wipe marker is removed by the transaction that performs the wipe.
const BACKUP_WIPE_KEPT_TABLES: [&str; 15] = [
    "backup_plane_wipe_pending",
    "backup_wipe_journal",
    "capture_attempt_latch",
    "cloud_state",
    "enrollment_challenges",
    "enrollment_intents",
    "generation_seq_watermark",
    "pending_enrollment",
    "pending_purge",
    "pending_recovery_confirm",
    "restore_journal",
    "restore_run_details",
    "restore_unit_runs",
    "rotation_wal",
    "scheduled_verify_runs",
];

/// Backup-plane tables the backup wipe empties by name: published and staged
/// generations with their publication state, the dedup map, the PageDb
/// slab-death map that head maps are built from, the journal cursor, and
/// rows that name a generation number the wipe makes meaningless.
/// `generations` comes before the two aggregates its triggers maintain.
///
/// Session and container state is not listed here: every table with a
/// `session_ref` column is emptied, so a session table a later migration adds
/// is wiped without being named. `root_store` and the cut tables without a
/// `session_ref` column are covered by `BACKUP_WIPE_SESSION_TABLES` and
/// `CUT_COORDINATION_TABLES`.
const BACKUP_WIPE_PLANE_TABLES: [&str; 17] = [
    "generations",
    "generation_status_counts",
    "published_history_summary",
    "generation_retirement_tombstones",
    "publication_attempts",
    "publication_claim_batches",
    "publication_replan_exclusions",
    "publication_reservations",
    "publication_sources",
    "publication_upload_receipts",
    "dedup_map_chunks",
    "dedup_map_meta",
    "page_db_slab_deaths",
    "journal_chain",
    "last_publish_failure",
    "descriptor_rejection_latch",
    "descriptor_rejection_modules",
];

/// Session state the backup wipe empties although it has no `session_ref`
/// column: the persisted session token root set.
const BACKUP_WIPE_SESSION_TABLES: [&str; 1] = ["root_store"];

// Historical SQL retains redundant comments and singleton UNIQUE constraints so
// already-applied migrations remain reproducible; schema cleanup is appended.
// SQLite requires separate INSERT/UPDATE triggers, even when their bodies match.
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: r#"
        CREATE TABLE generations (
            device_seq INTEGER PRIMARY KEY AUTOINCREMENT,  -- §6 writer.device_seq:
                                                           -- monotonic, never reused
                                                           -- even after row deletes
            pub_id BLOB NOT NULL UNIQUE,
            commit_hash BLOB NOT NULL,
            manifest_object_id BLOB NOT NULL,
            entry_count INTEGER NOT NULL,
            staged_bytes INTEGER NOT NULL,
            published INTEGER NOT NULL DEFAULT 0,          -- 0 local, 1 cloud-acked
            created_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE staging_journal (
            pub_id BLOB PRIMARY KEY,            -- 16 bytes, client-minted
            object_id BLOB NOT NULL,            -- envelope object id of the blob
            journal_blob BLOB NOT NULL,         -- §4-sealed ciphertext
            updated_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE dedup_map (
            id INTEGER PRIMARY KEY CHECK (id = 1),  -- single row
            object_id BLOB NOT NULL,
            map_blob BLOB NOT NULL,             -- §4-sealed ciphertext
            updated_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE restore_journal (
            restore_id BLOB NOT NULL,           -- 16 bytes per restore run
            entry_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN (
                'prepared','installing','installed','validated_offline',
                'seeded','committed','rolled_back'
            )),
            detail_blob BLOB,                   -- §4-sealed step detail (paths)
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (restore_id, entry_id)
        ) STRICT;

        CREATE TABLE lease_state (
            session_ref BLOB PRIMARY KEY,       -- 16 bytes, opaque handle
            state TEXT NOT NULL CHECK (state IN (
                'inactive','active','uncertain','local_only','handoff',
                'takeover_verify','ambiguous','acquire_ambiguous',
                'parked','forked'
            )),
            classification_blob BLOB,           -- §4-sealed {term, base_token_hash, cloud_durable}
            last_token_hash BLOB,               -- 32 bytes (hash only, non-secret)
            acquire_id BLOB,                    -- 16 bytes when an acquisition is in flight
            updated_at INTEGER NOT NULL
        ) STRICT;
    "#,
    },
    Migration {
        version: 2,
        statements: r#"
        CREATE TABLE journal_chain (
            id INTEGER PRIMARY KEY CHECK (id = 1),  -- single-row cursor
            next_seq INTEGER NOT NULL,
            prev_object_id BLOB NOT NULL             -- 16 bytes
        ) STRICT;
    "#,
    },
    Migration {
        version: 3,
        statements: r#"
        CREATE TABLE gc_plan_wal (
            plan_digest BLOB PRIMARY KEY,
            phase INTEGER NOT NULL CHECK (phase IN (1, 2)),
            plan_body BLOB NOT NULL,
            control_record BLOB NOT NULL,
            state TEXT NOT NULL CHECK (state IN (
                'PREPARED','PREIMAGE_STORED','RECORD_COMMITTED',
                'APPLIED','ORPHANED','ABANDONED'
            )),
            updated_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE gc_sweeps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            phase INTEGER NOT NULL CHECK (phase IN (1, 2)),
            plan_digest BLOB NOT NULL,
            wal_digest BLOB NOT NULL,
            completed_at INTEGER NOT NULL
        ) STRICT;
    "#,
    },
    Migration {
        version: 4,
        statements: r#"
        ALTER TABLE lease_state ADD COLUMN classification_term INTEGER;
        ALTER TABLE lease_state ADD COLUMN classification_token_hash BLOB;
        ALTER TABLE lease_state ADD COLUMN classification_cloud_durable INTEGER;
        ALTER TABLE lease_state ADD COLUMN ack_through_seq INTEGER NOT NULL DEFAULT 0;

        CREATE TABLE session_roots (
            session_ref BLOB PRIMARY KEY,
            last_verified_token_hash BLOB NOT NULL,
            token_seq INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE fork_nonces (
            session_ref BLOB NOT NULL,
            base_token_hash BLOB NOT NULL,
            nonce BLOB NOT NULL,
            PRIMARY KEY (session_ref, base_token_hash)
        ) STRICT;

        CREATE TABLE root_store (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            roots_blob BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE session_watermarks (
            session_ref BLOB PRIMARY KEY,
            durable_watermark INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE retired_roots (
            session_ref BLOB PRIMARY KEY,
            terminal_token_hash BLOB NOT NULL,
            terminal_token_seq INTEGER NOT NULL
        ) STRICT;
    "#,
    },
    Migration {
        version: 5,
        statements: r#"
        ALTER TABLE lease_state ADD COLUMN pub_ok TEXT NOT NULL DEFAULT 'ok'
            CHECK (pub_ok IN ('ok','quota_blocked','entitlement_blocked','corrupt_parked'));
        UPDATE lease_state SET pub_ok = 'quota_blocked'
            WHERE classification_cloud_durable = 0;
        "#,
    },
    Migration {
        version: 6,
        statements: r#"
        CREATE TABLE writer_claim_watermarks (
            session_ref BLOB PRIMARY KEY,
            claim_seq INTEGER NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 7,
        statements: r#"
        CREATE TABLE session_wal_records (
            session_ref BLOB NOT NULL,
            seq INTEGER NOT NULL,
            bytes BLOB NOT NULL,
            PRIMARY KEY (session_ref, seq)
        ) STRICT;

        CREATE TABLE writer_upload_watermarks (
            session_ref BLOB PRIMARY KEY,
            uploaded_through INTEGER NOT NULL
        ) STRICT;
    "#,
    },
    Migration {
        version: 8,
        statements: r#"
        CREATE TABLE pending_enrollment (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            account_id BLOB NOT NULL,
            request_digest BLOB NOT NULL UNIQUE,
            request_blob BLOB NOT NULL,
            ephemeral_secret BLOB NOT NULL,
            device_seed BLOB NOT NULL,
            created_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE consumed_enrollments (
            request_digest BLOB PRIMARY KEY,
            consumed_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE cloud_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            purged INTEGER NOT NULL DEFAULT 0
        ) STRICT;
    "#,
    },
    Migration {
        version: 9,
        statements: r#"
        CREATE TABLE pending_recovery_confirm (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            account_id BLOB NOT NULL,
            code_hash BLOB NOT NULL,
            key_epoch INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        ) STRICT;
    "#,
    },
    Migration {
        version: 10,
        statements: r#"
        CREATE TABLE restore_unit_runs (
            run_id BLOB PRIMARY KEY,
            kind TEXT NOT NULL,
            unit_id TEXT NOT NULL,
            generation INTEGER NOT NULL,
            command_id BLOB NOT NULL,
            state TEXT NOT NULL CHECK (state IN (
                'persisted','materializing','invoking','completed'
            )),
            owner_outcomes_json BLOB NOT NULL,
            created_at INTEGER NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 11,
        statements: r#"
        ALTER TABLE generations ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0;
        "#,
    },
    Migration {
        version: 12,
        statements: r#"
        CREATE TABLE enrollment_challenges (
            challenge_id BLOB PRIMARY KEY,
            account_id BLOB NOT NULL,
            request_digest BLOB NOT NULL,
            request_blob BLOB NOT NULL,
            challenge_blob BLOB NOT NULL,
            responder_ephemeral_secret BLOB NOT NULL,
            transcript_hash BLOB NOT NULL,
            responder_signing_public BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        ) STRICT;

        DROP TABLE IF EXISTS consumed_enrollments;

        CREATE TABLE enrollment_intents (
            challenge_id BLOB PRIMARY KEY,
            account_id BLOB NOT NULL,
            request_digest BLOB NOT NULL,
            request_blob BLOB NOT NULL,
            challenge_blob BLOB NOT NULL,
            responder_ephemeral_secret BLOB NOT NULL,
            transcript_hash BLOB NOT NULL,
            responder_signing_public BLOB NOT NULL,
            initiator_signing_public BLOB NOT NULL,
            initiator_ephemeral_public BLOB NOT NULL,
            expected_head BLOB NOT NULL,
            expected_seq INTEGER NOT NULL,
            new_pseudonym BLOB NOT NULL,
            record_wire BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 13,
        statements: r#"
        CREATE TABLE writer_fold_state (
            session_ref BLOB PRIMARY KEY,
            barrier_count INTEGER NOT NULL DEFAULT 0,
            tail_bytes INTEGER NOT NULL DEFAULT 0,
            last_fold_unix_ms INTEGER NOT NULL DEFAULT 0,
            cumulative_archive_index BLOB NOT NULL DEFAULT X'',
            pending_claim_seq INTEGER,
            pending_archive_index BLOB,
            CHECK ((pending_claim_seq IS NULL) = (pending_archive_index IS NULL))
        ) STRICT;
        "#,
    },
    Migration {
        version: 14,
        statements: r#"
        ALTER TABLE generations ADD COLUMN chunk_policy TEXT NOT NULL DEFAULT 'cdc'
            CHECK (chunk_policy IN ('cdc', 'fixed-256k'));
        "#,
    },
    Migration {
        version: 15,
        statements: r#"
        -- NULL means this generation predates durable publish accounting.
        -- NULL means this generation predates durable publish accounting.
        -- `uploaded_objects` is the saturation numerator (publishing costs one
        -- round trip per object); `uploaded_bytes` is reported context.
        ALTER TABLE generations ADD COLUMN uploaded_bytes INTEGER;
        ALTER TABLE generations ADD COLUMN uploaded_objects INTEGER;
        "#,
    },
    Migration {
        version: 16,
        statements: r#"
        -- A control record this device signed and is about to append to the
        -- server's chain, written BEFORE the append so it survives a failure
        -- anywhere after it.
        --
        -- Two things depend on this row existing. Recovery: a device whose
        -- append landed but whose local head did not advance is refused on
        -- every signed request, and the only read that would teach it the new
        -- head is itself gated by the credential it can no longer mint. Since
        -- the device AUTHORED the record, it can compute the head that record
        -- produces and retry the mint with it -- but only if the record
        -- survived the process that failed. Diagnosis: without this row the
        -- sole evidence that an append happened lives on the server, readable
        -- only with the credential the append just invalidated.
        --
        -- Keyed by seq: the chain is linear, so one record per position, and
        -- a retry that rebuilds the same position replaces rather than
        -- accumulates.
        CREATE TABLE pending_control_appends (
            seq INTEGER PRIMARY KEY,
            control_record BLOB NOT NULL,
            created_at INTEGER NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 17,
        statements: r#"
        -- The last signed server expiry becomes the durable deadline while a
        -- renewal is UNCERTAIN. It must survive process restart so the scheduler
        -- can eventually execute the UNCERTAIN -> LOCAL_ONLY transition.
        ALTER TABLE lease_state ADD COLUMN renewal_deadline_unix_ms INTEGER;
        "#,
    },
    Migration {
        version: 18,
        statements: r#"
        -- A rotation must survive the gap between the durable KEY_ROTATE append
        -- and the matched keystore update. The seed is a non-secret PRF input;
        -- the device signing seed remains the key and never enters this store.
        CREATE TABLE rotation_wal (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            derivation_seed BLOB NOT NULL,
            new_epoch INTEGER NOT NULL,
            control_record BLOB NOT NULL,
            state TEXT NOT NULL CHECK (state IN (
                'PREPARED','RECORD_COMMITTED','APPLIED'
            )),
            updated_at INTEGER NOT NULL
        ) STRICT;

        -- Keep the non-secret derivation seed until typed confirmation so a
        -- response-lost retry can display the identical recovery code.
        ALTER TABLE pending_recovery_confirm ADD COLUMN derivation_seed BLOB;
        "#,
    },
    Migration {
        version: 19,
        statements: r#"
        -- The account DO destroys its own purge flag and roster when deletion
        -- completes. This local row is therefore the only durable evidence
        -- that an absent account was intentionally purged rather than never
        -- enrolled. It is written after the signed purge request succeeds and
        -- before the destructive DELETE is dispatched.
        CREATE TABLE pending_purge (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            account_id BLOB NOT NULL,
            state TEXT NOT NULL CHECK (state = 'DISPATCHED'),
            updated_at INTEGER NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 20,
        statements: r#"
        -- A generation sequence enters signed protocol material before its
        -- completed ledger row exists. Keep that allocation in a separate
        -- monotonic watermark so retiring ledger rows cannot rewind it.
        CREATE TABLE generation_seq_watermark (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            reserved_through INTEGER NOT NULL CHECK (reserved_through >= 0)
        ) STRICT;

        -- Existing stores may already have deleted their highest generation.
        -- sqlite_sequence is SQLite's durable AUTOINCREMENT high-water mark;
        -- unlike MAX(generations.device_seq), it survives DELETE and VACUUM.
        -- The surviving-row maximum is only a defensive floor if the internal
        -- sequence entry is absent.
        INSERT INTO generation_seq_watermark(id, reserved_through)
        VALUES (
            1,
            MAX(
                COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'generations'), 0),
                COALESCE((SELECT MAX(device_seq) FROM generations), 0)
            )
        );
        "#,
    },
    Migration {
        version: 21,
        statements: r#"
        -- NULL identifies a legacy run whose resolved participant plan was not
        -- recorded. Such a run may already contain a landed owner outcome, so
        -- callers must refuse it rather than guess which plan produced it.
        ALTER TABLE restore_unit_runs ADD COLUMN participant_plan_digest BLOB
            CHECK (participant_plan_digest IS NULL OR length(participant_plan_digest) = 32);
        "#,
    },
    Migration {
        version: 22,
        statements: r#"
        -- This row is created only by a real descriptor refusal. In particular,
        -- migration does not invent a timestamp or count for legacy stores.
        CREATE TABLE capture_refusal_latch (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            refusal_count INTEGER NOT NULL CHECK (refusal_count > 0),
            last_refused_at INTEGER NOT NULL,
            generation_before_refusal INTEGER CHECK (generation_before_refusal >= 0)
        ) STRICT;

        -- A fleet refusal can name more than one rejected descriptor. Keep each
        -- module paired with its reason while the single latch counts attempts.
        CREATE TABLE capture_refusal_modules (
            module_id TEXT PRIMARY KEY,
            reason TEXT NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 23,
        statements: r#"
        -- One active lease-free inventory walk. Its identity fences a resumed
        -- cursor to the sweep epoch and full snapshot digest that produced it.
        CREATE TABLE gc_preview_walk (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            sweep_epoch INTEGER NOT NULL CHECK (sweep_epoch >= 0),
            snapshot_digest BLOB NOT NULL CHECK (length(snapshot_digest) = 32),
            next_cursor BLOB CHECK (next_cursor IS NULL OR length(next_cursor) = 16),
            previous_page_digest BLOB NOT NULL CHECK (length(previous_page_digest) = 32),
            pages_fetched INTEGER NOT NULL CHECK (pages_fetched > 0),
            rows_fetched INTEGER NOT NULL CHECK (rows_fetched >= 0),
            elapsed_ms INTEGER NOT NULL CHECK (elapsed_ms >= 0),
            updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
        ) STRICT;

        -- Pages append once, so advancing a cursor never rewrites an inventory-
        -- sized JSON blob. The module decodes and joins them only at terminal.
        CREATE TABLE gc_preview_walk_pages (
            page_number INTEGER PRIMARY KEY CHECK (page_number > 0),
            page_json BLOB NOT NULL CHECK (length(page_json) > 0)
        ) STRICT;

        -- Completion cadence is independent of the active slice cursor. Clearing
        -- a consumed inventory must not make the next scheduler tick start over.
        CREATE TABLE gc_preview_cadence (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            completed_at_ms INTEGER NOT NULL CHECK (completed_at_ms >= 0)
        ) STRICT;
        "#,
    },
    Migration {
        version: 24,
        // Every capture ATTEMPT, not only refusals. `capture_refusal_latch` has
        // exactly one writer (invalid descriptors), so the dedup refusal that
        // halted this box for eleven hours never reached it and backup.status
        // reported captureRefusal: null throughout.
        //
        // Attempts rather than failures, because the diagnostic hole was not
        // "which failure" -- it was that `staleness: behind` with no refusal
        // could not distinguish IDLE from HALTED from LOOP-DEAD. A routine
        // outcome carrying its timestamp is the positive signal that the loop
        // RAN and found nothing, and SILENCE -- no row newer than a couple of
        // cadences -- becomes the loudest state, because it means the loop
        // stopped reaching the funnel at all. Nothing on this box could express
        // that state while it was in it.
        //
        // One row; the latest attempt supersedes. History lives in the log, and
        // this is the gauge an operator reads at a glance.
        statements: r#"
        CREATE TABLE capture_attempt_latch (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            -- The refusal code verbatim, NULL for a successful capture. Stored
            -- as the funnel wrote it, so a code this schema has never heard of
            -- is recorded rather than dropped.
            outcome_code TEXT,
            detail TEXT,
            attempted_at INTEGER NOT NULL CHECK (attempted_at >= 0),
            -- Consecutive non-success attempts, reset on success: a STREAK, not
            -- a lifetime total. A counter that only ever increases is a
            -- deadline, not a threshold.
            consecutive_failures INTEGER NOT NULL CHECK (consecutive_failures >= 0)
        ) STRICT;
        "#,
    },
    Migration {
        version: 25,
        // The dedup map is one row BY SCHEMA: `CHECK (id = 1)` on dedup_map. That
        // constraint reads as an idempotency convenience and is really a ceiling,
        // so every encoding hits a wall and only chunking removes one. At PageDb
        // scale the map serialises to ~120 MiB against a 16 MiB per-object wire
        // cap, so it silently stopped persisting the day PageDb was enrolled --
        // which forced every capture to rebuild from the published manifest, and
        // a PageDb rebuild needs slab bytes that live only in the cloud once the
        // predecessor sweep has run. Eleven hours of halted captures.
        //
        // Chunks carry a COMPLETENESS MANIFEST (chunk_count + whole-map digest)
        // rather than being read as "whatever rows are present": a partial set
        // must read as ABSENT, never as a smaller map. A torn map that looks
        // valid is worse than no map, because the capture would trust it and
        // re-upload everything it believes is new.
        statements: r#"
        CREATE TABLE dedup_map_chunks (
            seq INTEGER PRIMARY KEY CHECK (seq >= 0),
            chunk_blob BLOB NOT NULL CHECK (length(chunk_blob) > 0)
        ) STRICT;

        CREATE TABLE dedup_map_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            object_id BLOB NOT NULL CHECK (length(object_id) = 16),
            -- The number of chunks the writer committed. A reader that finds a
            -- different count reports ABSENT: the set is torn, not smaller.
            chunk_count INTEGER NOT NULL CHECK (chunk_count > 0),
            -- BLAKE3 over the concatenated plaintext, so a reader can prove the
            -- reassembly is what the writer sealed rather than trusting that the
            -- rows it happened to find are the rows that were written.
            body_digest BLOB NOT NULL CHECK (length(body_digest) = 32),
            updated_at INTEGER NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 26,
        // Phase visibility for a RUNNING capture. Without it the latch can only
        // speak when a run RETURNS, so a capture and its upload -- the longest
        // and most interesting interval -- read as the previous attempt's
        // refusal. Nullable: NULL means no run is in a phase, which is the
        // resting state and distinct from a phase whose name we failed to
        // record.
        statements: r#"
        ALTER TABLE capture_attempt_latch ADD COLUMN phase TEXT;
        ALTER TABLE capture_attempt_latch ADD COLUMN phase_at INTEGER;
        "#,
    },
    Migration {
        version: 27,
        // A deleted generation can still be this device's live cloud head. Keep
        // the identity needed to recognize that readback; otherwise deletion
        // turns our own landed publication into indistinguishable equivocation.
        // The observed-head columns are filled only after cloud readback proves
        // the retired commit landed, and then become the durable CAS parent for
        // freshly planned generations.
        statements: r#"
        CREATE TABLE generation_retirement_tombstones (
            device_seq INTEGER PRIMARY KEY CHECK (device_seq > 0),
            pub_id BLOB NOT NULL UNIQUE CHECK (length(pub_id) = 16),
            commit_hash BLOB NOT NULL UNIQUE CHECK (length(commit_hash) = 32),
            retired_at INTEGER NOT NULL CHECK (retired_at >= 0),
            cause TEXT NOT NULL CHECK (length(cause) > 0),
            landed_object_id BLOB CHECK (landed_object_id IS NULL OR length(landed_object_id) = 16),
            landed_key_epoch INTEGER CHECK (landed_key_epoch IS NULL OR landed_key_epoch >= 0),
            landed_encoding_id INTEGER CHECK (landed_encoding_id IS NULL OR landed_encoding_id BETWEEN 0 AND 255),
            CHECK ((landed_object_id IS NULL) = (landed_key_epoch IS NULL)),
            CHECK ((landed_object_id IS NULL) = (landed_encoding_id IS NULL))
        ) STRICT;
        "#,
    },
    Migration {
        version: 28,
        // The walk spans scheduler ticks, process restarts, and management retries,
        // so its owner is the stable entrypoint rather than one process or request.
        // Legacy rows belong to the scheduler, the normal owner, so an upgrade does
        // not park an active walk until the stale-takeover deadline.
        statements: r#"
        ALTER TABLE gc_preview_walk ADD COLUMN owner TEXT NOT NULL
            DEFAULT 'scheduler' CHECK (length(owner) > 0);
        "#,
    },
    Migration {
        version: 29,
        // A waiting consumer reserves the completed verdict, not a second cursor.
        // This marker survives process restarts and is cleared atomically with the
        // shared walk after that consumer has taken the durable pages.
        statements: r#"
        CREATE TABLE gc_preview_walk_consumers (
            consumer TEXT PRIMARY KEY CHECK (length(consumer) > 0)
        ) STRICT;
        "#,
    },
    Migration {
        version: 30,
        // A last outcome is a point in time. These columns retain the failure
        // streak's accumulated cost and cadence so the loop keeps reporting its
        // standing burn between attempts. Nullable byte totals preserve the
        // distinction between never measured and measured as zero.
        //
        // The environment witness lets a tripped scheduler circuit close only
        // when its capture contract, source identity/availability, or executable
        // changes. A timer would merely replay a permanent expensive failure more
        // slowly; an event witness lets transient recovery proceed without making
        // the ceiling require a human reset.
        statements: r#"
        ALTER TABLE capture_attempt_latch ADD COLUMN streak_started_at INTEGER;
        ALTER TABLE capture_attempt_latch ADD COLUMN measured_attempts INTEGER NOT NULL DEFAULT 0
            CHECK (measured_attempts >= 0);
        ALTER TABLE capture_attempt_latch ADD COLUMN streak_bytes_read INTEGER
            CHECK (streak_bytes_read IS NULL OR streak_bytes_read >= 0);
        ALTER TABLE capture_attempt_latch ADD COLUMN streak_bytes_written INTEGER
            CHECK (streak_bytes_written IS NULL OR streak_bytes_written >= 0);
        ALTER TABLE capture_attempt_latch ADD COLUMN last_bytes_read INTEGER
            CHECK (last_bytes_read IS NULL OR last_bytes_read >= 0);
        ALTER TABLE capture_attempt_latch ADD COLUMN last_bytes_written INTEGER
            CHECK (last_bytes_written IS NULL OR last_bytes_written >= 0);
        ALTER TABLE capture_attempt_latch ADD COLUMN attempt_environment BLOB
            CHECK (attempt_environment IS NULL OR length(attempt_environment) = 32);
        ALTER TABLE capture_attempt_latch ADD COLUMN failure_phase TEXT;
        ALTER TABLE capture_attempt_latch ADD COLUMN recovered_at INTEGER;
        ALTER TABLE capture_attempt_latch ADD COLUMN recovery_reason TEXT;
        "#,
    },
    Migration {
        version: 31,
        // Skips are facts about one completed generation, so they stay on that
        // generation rather than the latest-attempt latch. NULL means a legacy
        // generation was never measured; an encoded empty list means measured
        // and clean. The nullable addition lets older binaries keep selecting and
        // inserting their known columns.
        //
        // The three causes a writer can currently emit are permanent structural
        // facts: an excluded root was a symlink, a filesystem node was non-regular,
        // or a capture mechanism had no implementation. Transient I/O never enters
        // Journal.skipped; it aborts capture. Do not reserve a transient cause here:
        // add one only if an emitting skip path and its test are added together.
        statements: r#"
        ALTER TABLE generations ADD COLUMN capture_skips_json BLOB
            CHECK (capture_skips_json IS NULL OR length(capture_skips_json) > 0);
        "#,
    },
    Migration {
        version: 32,
        // Legacy occupancy columns are created under their historical names so
        // an existing v32-v34 store and a fresh store take the same v35 rename.
        // Split string fragments keep those deleted names out of the current
        // symbol inventory while preserving the immutable migration sequence.
        statements: concat!(
            "ALTER TABLE generations ADD COLUMN manifest_",
            "references INTEGER ",
            "CHECK (manifest_",
            "references IS NULL OR manifest_",
            "references >= 0); ",
            "ALTER TABLE generations ADD COLUMN manifest_entry_",
            "references_json BLOB ",
            "CHECK (manifest_entry_",
            "references_json IS NULL OR length(manifest_entry_",
            "references_json) > 0);"
        ),
    },
    Migration {
        version: 33,
        // When this generation's publication completed — the input to publish
        // staleness reporting. Written in the same UPDATE that flips
        // `published`, so a row can never be published with its publish time
        // unknown going forward. NULL on a published row means the row
        // predates this column; those are backfilled from `created_at`, the
        // closest honest approximation — historically a publish followed its
        // capture within minutes, and the alternative (NULL forever) would
        // read every upgraded install as never-published until its next
        // publish. Staged-unpublished rows stay NULL: they have no publish
        // time, and inventing one would mask exactly the stall this column
        // exists to report.
        statements: r#"
        ALTER TABLE generations ADD COLUMN published_at INTEGER
            CHECK (published_at IS NULL OR published_at >= 0);
        UPDATE generations SET published_at = created_at WHERE published = 1;
        "#,
    },
    Migration {
        version: 34,
        // One immutable upload attempt survives ambiguous PUT/finalize outcomes.
        // A terminal typed refusal clears the row before the writer advances the
        // claim sequence; retryable failures leave every binding field intact.
        statements: r#"
        CREATE TABLE pending_tail_claims (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref) = 16),
            claim_seq INTEGER NOT NULL CHECK(claim_seq >= 0),
            first_seq INTEGER NOT NULL CHECK(first_seq >= 0),
            last_seq INTEGER NOT NULL CHECK(last_seq >= first_seq),
            object_id BLOB NOT NULL CHECK(length(object_id) = 16),
            wire_len INTEGER NOT NULL CHECK(wire_len >= 0),
            wire_b3 BLOB NOT NULL CHECK(length(wire_b3) = 32),
            account_generation INTEGER NOT NULL CHECK(account_generation >= 0),
            key_epoch INTEGER NOT NULL CHECK(key_epoch >= 0)
        ) STRICT;
        "#,
    },
    Migration {
        version: 35,
        // Re-denominate the removed manifest-reference budget as generation
        // closure occupancy and add the post-cutover observables recorded by the
        // same generation insert. The region-addressed reference column added here
        // is retired; current code neither reads nor writes it. It remains in the
        // historical migration because store migrations are additive by policy:
        // dropping it from live stores would break rollback to an older binary.
        statements: concat!(
            "ALTER TABLE generations RENAME COLUMN manifest_",
            "references TO generation_closure_objects; ",
            "ALTER TABLE generations RENAME COLUMN manifest_entry_",
            "references_json TO generation_closure_entries_json; ",
            "ALTER TABLE generations ADD COLUMN reused_objects INTEGER ",
            "CHECK (reused_objects IS NULL OR reused_objects >= 0); ",
            "ALTER TABLE generations ADD COLUMN region_addressed_references INTEGER ",
            "CHECK (region_addressed_references IS NULL OR region_addressed_references >= 0);"
        ),
    },
    Migration {
        version: 36,
        // Cloud Plane v2 makes reclamation server-owned and removes the generic
        // control-append journal. Keep only operation-specific recovery witnesses,
        // exact publish receipts, and session protection roots.
        statements: r#"
        DROP TABLE IF EXISTS gc_plan_wal;
        DROP TABLE IF EXISTS gc_sweeps;
        DROP TABLE IF EXISTS gc_preview_walk_consumers;
        DROP TABLE IF EXISTS gc_preview_walk_pages;
        DROP TABLE IF EXISTS gc_preview_walk;
        DROP TABLE IF EXISTS gc_preview_cadence;
        DROP TABLE IF EXISTS pending_control_appends;
         ALTER TABLE pending_recovery_confirm ADD COLUMN reset_record BLOB;
         ALTER TABLE pending_recovery_confirm ADD COLUMN rekey_record BLOB;
         CREATE TABLE publication_reservations (
            pub_id BLOB PRIMARY KEY CHECK(length(pub_id) = 16),
            bytes INTEGER NOT NULL CHECK(bytes >= 0),
            expires_at INTEGER NOT NULL CHECK(expires_at >= 0)
        ) STRICT;
        CREATE TABLE publication_attempts (
            generation_seq INTEGER PRIMARY KEY CHECK(generation_seq >= 0),
            pub_id BLOB NOT NULL CHECK(length(pub_id) = 16),
            attempt INTEGER NOT NULL CHECK(attempt >= 0)
        ) STRICT;
        CREATE TABLE publication_replan_exclusions (
            object_id BLOB PRIMARY KEY CHECK(length(object_id) = 16)
        ) STRICT;
        CREATE TABLE publication_claim_batches (
            pub_id BLOB NOT NULL CHECK(length(pub_id) = 16),
            batch_seq INTEGER NOT NULL CHECK(batch_seq >= 0),
            claims_json BLOB NOT NULL CHECK(length(claims_json) > 0),
            reply_json BLOB NOT NULL CHECK(length(reply_json) > 0),
            PRIMARY KEY(pub_id, batch_seq)
        ) STRICT;
        CREATE TABLE session_protected_unions (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref) = 16),
            token_object_id BLOB NOT NULL CHECK(length(token_object_id) = 16),
            token_seq INTEGER NOT NULL CHECK(token_seq >= 0),
            roots BLOB NOT NULL CHECK(length(roots) % 16 = 0)
        ) STRICT;
        "#,
    },
    Migration {
        version: 37,
        // Who started the attempt. The latch keeps one row, so a streak it
        // reports is only attributable if the row says who drove it: a streak of
        // five past a ceiling of three reads identically as "the ceiling failed"
        // and as "an operator ran backup.run twice by hand", and the gauge could
        // not tell those apart while an operator was looking straight at it.
        //
        // Only the automatic scheduler is governed by the capture ceiling, so
        // scheduler and management are the two values that change how a streak
        // should be read. See CaptureCaller for what each value means.
        //
        // No value CHECK, for the same reason outcome_code has none: a caller
        // string this schema has never heard of is recorded as written rather
        // than rejected, and a reader that does not recognize it reports UNKNOWN
        // instead of mistaking it for a caller it does know.
        //
        // NOT NULL DEFAULT 'unknown' backfills the pre-existing row, which is the
        // honest value for an attempt nobody recorded a caller on. Guessing
        // 'scheduler' there would make the very first reading of this column a
        // fabricated attribution -- exactly the answer this column exists to stop
        // inventing.
        statements: r#"
        ALTER TABLE capture_attempt_latch ADD COLUMN caller TEXT NOT NULL DEFAULT 'unknown';
        "#,
    },
    Migration {
        version: 38,
        // When every object a claim batch told this device to upload was PUT
        // and read back intact (length and BLAKE3 matching the claim), in unix
        // milliseconds. NULL means that has not been confirmed, so a resumed
        // publish must upload the batch again.
        //
        // A column on the claim batch row rather than a sibling table: the
        // marker can then never outlive the row it describes, and every path
        // that deletes claim batches (publication completion, stale-plan
        // recovery, reservation rotation) removes the marker in the same
        // statement without having to know it exists. The row's key is
        // (pub_id, batch_seq), so a marker cannot apply to another publication.
        //
        // Rows written before this migration read NULL: an in-flight
        // publication resumed across the upgrade re-uploads what it had done,
        // which is the old behaviour and never skips unconfirmed work.
        statements: r#"
        ALTER TABLE publication_claim_batches ADD COLUMN uploaded_at INTEGER
            CHECK (uploaded_at IS NULL OR uploaded_at >= 0);
        "#,
    },
    Migration {
        version: 39,
        // Outcomes of the scheduler's periodic restorability check: a sampled
        // backup.verify that reads every object from the cloud. It is the only
        // routine exercise of the whole cloud read path, and nobody waits on
        // its reply, so its result must be kept where status and health can
        // report it.
        //
        // One row per attempt, newest last, pruned to a short history by the
        // writer. A skipped attempt (no cloud target, run guard busy) is a row
        // of its own with a reason, so it can never be read as a passing
        // check and cannot overwrite the record of an earlier failure.
        //
        // `outcome` has no value CHECK, like capture_attempt_latch.outcome_code:
        // a reader that does not recognise a stored value reports it as
        // unknown rather than as the nearest value it knows.
        statements: r#"
        CREATE TABLE scheduled_verify_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attempted_at INTEGER NOT NULL CHECK(attempted_at >= 0),
            outcome TEXT NOT NULL,
            generation INTEGER CHECK(generation IS NULL OR generation >= 0),
            source TEXT,
            scope TEXT,
            objects_checked INTEGER CHECK(objects_checked IS NULL OR objects_checked >= 0),
            failure_count INTEGER NOT NULL DEFAULT 0 CHECK(failure_count >= 0),
            failures_json BLOB,
            skip_reason TEXT
        ) STRICT;
        "#,
    },
    Migration {
        version: 40,
        // The scheduled check retains its encoding totals independently of the
        // truncated failures array, including successful checks with no failures.
        statements: r#"
        ALTER TABLE scheduled_verify_runs ADD COLUMN encodings_json BLOB;
        "#,
    },
    Migration {
        version: 41,
        // Churn observability: records per-generation and per-entry fresh capture
        // accounting so backup.status can report newly written objects and ciphertext
        // bytes without decoding manifests. Older generations without this data read
        // NULL (honest absence, never a false zero).
        statements: r#"
        ALTER TABLE generations ADD COLUMN new_objects INTEGER
            CHECK (new_objects IS NULL OR new_objects >= 0);
        ALTER TABLE generations ADD COLUMN new_bytes INTEGER
            CHECK (new_bytes IS NULL OR new_bytes >= 0);
        ALTER TABLE generations ADD COLUMN generation_entry_new_json BLOB
            CHECK (generation_entry_new_json IS NULL OR length(generation_entry_new_json) > 0);
        "#,
    },
    Migration {
        version: 42,
        // Status reads only the newest three published rows; retention and
        // reconciliation also filter by publication state and sequence.
        statements: "CREATE INDEX generations_published_seq ON generations(published, device_seq);",
    },
    Migration {
        version: 43,
        // Stream byte ends outlive uploaded WAL payload pruning. Admission
        // advances them in the same fenced transaction as the record append.
        statements: r#"
        CREATE TABLE session_stream_offsets (
            session_ref BLOB NOT NULL CHECK(length(session_ref) = 16),
            stream TEXT NOT NULL CHECK(length(CAST(stream AS BLOB)) BETWEEN 1 AND 64),
            end_offset INTEGER NOT NULL CHECK(end_offset >= 0),
            PRIMARY KEY(session_ref, stream)
        ) STRICT;
        "#,
    },
    Migration {
        version: 44,
        statements: r#"
        -- NULL is unknown, not evidence that automatic self-succession is safe.
        ALTER TABLE lease_state ADD COLUMN loss_cause TEXT
            CHECK(loss_cause IS NULL OR loss_cause IN ('expired', 'foreign_holder'));
        "#,
    },
    Migration {
        version: 45,
        // Backfill the published count and invalid timestamp-interval count once.
        // Triggers maintain both using indexed neighbors when history changes.
        statements: include_str!("published_history.sql"),
    },
    Migration {
        version: 46,
        statements: include_str!("session_fold_plan_cutover.sql"),
    },
    Migration {
        version: 47,
        // Completed captures resolve refusals even after their payloads retire;
        // reserved identities alone do not prove a capture succeeded.
        statements: r#"
        ALTER TABLE generation_seq_watermark ADD COLUMN captured_through INTEGER NOT NULL DEFAULT 0 CHECK(captured_through >= 0);
        UPDATE generation_seq_watermark SET captured_through = MAX(
            COALESCE((SELECT MAX(device_seq) FROM generations),0),
            COALESCE((SELECT MAX(device_seq) FROM generation_retirement_tombstones WHERE device_seq <= reserved_through),0));
        DROP TABLE staging_journal;
        DROP TABLE dedup_map;
        DROP TABLE retired_roots;
        ALTER TABLE lease_state DROP COLUMN classification_blob;
        CREATE TABLE generation_retirement_tombstones_new (
            device_seq INTEGER PRIMARY KEY CHECK(device_seq > 0),
            pub_id BLOB NOT NULL UNIQUE CHECK(length(pub_id) = 16),
            commit_hash BLOB NOT NULL UNIQUE CHECK(length(commit_hash) = 32),
            retired_at INTEGER NOT NULL CHECK(retired_at >= 0),
            cause TEXT NOT NULL CHECK(length(cause) > 0)
        ) STRICT;
        INSERT INTO generation_retirement_tombstones_new SELECT device_seq,pub_id,commit_hash,retired_at,cause FROM generation_retirement_tombstones;
        DROP TABLE generation_retirement_tombstones;
        ALTER TABLE generation_retirement_tombstones_new RENAME TO generation_retirement_tombstones;
        -- Keep a short diagnostic history of completed restores. Pending runs
        -- retain their command identity indefinitely so retries cannot re-invoke owners.
        CREATE INDEX restore_unit_pending ON restore_unit_runs(kind,unit_id,generation,created_at DESC,run_id DESC) WHERE state != 'completed';
        CREATE INDEX restore_unit_pending_plan ON restore_unit_runs(kind,unit_id,generation,participant_plan_digest,created_at DESC,run_id DESC) WHERE state != 'completed';
        CREATE INDEX restore_unit_completed ON restore_unit_runs(created_at DESC,run_id DESC) WHERE state = 'completed';
        DELETE FROM restore_unit_runs WHERE run_id IN (SELECT run_id FROM restore_unit_runs WHERE state='completed' ORDER BY created_at DESC,run_id DESC LIMIT -1 OFFSET 100);
        CREATE TRIGGER restore_unit_retention_insert AFTER INSERT ON restore_unit_runs WHEN NEW.state='completed' BEGIN
            DELETE FROM restore_unit_runs WHERE run_id IN (SELECT run_id FROM restore_unit_runs WHERE state='completed' ORDER BY created_at DESC,run_id DESC LIMIT -1 OFFSET 100);
        END;
        CREATE TRIGGER restore_unit_retention_update AFTER UPDATE OF state ON restore_unit_runs WHEN NEW.state='completed' BEGIN
            DELETE FROM restore_unit_runs WHERE run_id IN (SELECT run_id FROM restore_unit_runs WHERE state='completed' ORDER BY created_at DESC,run_id DESC LIMIT -1 OFFSET 100);
        END;
        CREATE INDEX generations_created_at ON generations(created_at);
        CREATE INDEX generations_published_at ON generations(published,published_at);
        CREATE TABLE generation_status_counts (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            staged INTEGER NOT NULL CHECK(staged>=0),
            unpublished INTEGER NOT NULL CHECK(unpublished>=0)
        ) STRICT;
        INSERT INTO generation_status_counts SELECT 1,COUNT(*),COALESCE(SUM(published=0),0) FROM generations;
        CREATE TRIGGER generation_status_insert AFTER INSERT ON generations BEGIN
            INSERT OR IGNORE INTO generation_status_counts VALUES(1,0,0);
            UPDATE generation_status_counts SET staged=staged+1,unpublished=unpublished+(NEW.published=0) WHERE singleton=1;
        END;
        CREATE TRIGGER generation_status_delete AFTER DELETE ON generations BEGIN
            UPDATE generation_status_counts SET staged=staged-1,unpublished=unpublished-(OLD.published=0) WHERE singleton=1;
        END;
        CREATE TRIGGER generation_status_update AFTER UPDATE OF published ON generations BEGIN
            UPDATE generation_status_counts SET unpublished=unpublished+(NEW.published=0)-(OLD.published=0) WHERE singleton=1;
        END;
        "#,
    },
    Migration {
        version: 48,
        statements: r#"
        -- Retry pacing survives writer reconstruction and process restart.
        CREATE TABLE session_writer_schedule (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            retry_at_unix_ms INTEGER NOT NULL CHECK(retry_at_unix_ms>=0),
            debounce_ms INTEGER NOT NULL CHECK(debounce_ms>=0)
        ) STRICT;
        -- Older binaries stored a server timestamp in a client-clock column.
        -- Require a new authenticated lifetime observation after upgrading.
        UPDATE lease_state SET renewal_deadline_unix_ms=NULL;
        "#,
    },
    Migration {
        version: 49,
        // One row per indexed session WAL record: its stream byte range and
        // the stream's SHA-256 running state at the record's end. Rows outlive
        // uploaded WAL payload pruning, so a stream's prefix digest is finished
        // from the stored state without reading payloads. A stream is indexed
        // only from offset 0, so the hashed byte count equals end_offset.
        statements: r#"
        CREATE TABLE session_record_index (
            session_ref BLOB NOT NULL CHECK(length(session_ref) = 16),
            seq INTEGER NOT NULL CHECK(seq > 0),
            stream TEXT NOT NULL CHECK(length(CAST(stream AS BLOB)) BETWEEN 1 AND 64),
            start_offset INTEGER NOT NULL CHECK(start_offset >= 0),
            end_offset INTEGER NOT NULL CHECK(end_offset >= start_offset),
            sha_chaining BLOB NOT NULL CHECK(length(sha_chaining) = 32),
            sha_tail BLOB NOT NULL CHECK(length(sha_tail) = end_offset % 64),
            PRIMARY KEY(session_ref, seq)
        ) STRICT;
        CREATE INDEX session_record_index_stream
            ON session_record_index(session_ref, stream, end_offset, seq);
        "#,
    },
    Migration {
        version: 50,
        // Cut decisions share the WAL admission transaction and survive restart.
        statements: r#"
        CREATE TABLE session_cuts (cut_id BLOB PRIMARY KEY CHECK(length(cut_id)=16), data BLOB NOT NULL) STRICT;
        CREATE TABLE session_cut_containers (cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id), session_ref BLOB NOT NULL CHECK(length(session_ref)=16), PRIMARY KEY(cut_id,session_ref)) STRICT;
        CREATE INDEX session_cut_container_lookup ON session_cut_containers(session_ref);
        CREATE TABLE session_handed_off (session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16), cut_id BLOB NOT NULL CHECK(length(cut_id)=16)) STRICT;
        "#,
    },
    Migration {
        version: 51,
        // Unlike account sequence numbers, the enrolment fence advances on clear.
        statements: r#"
        ALTER TABLE generation_seq_watermark ADD COLUMN enrollment_generation INTEGER NOT NULL DEFAULT 0 CHECK(enrollment_generation >= 0);
        "#,
    },
    Migration {
        version: 52,
        // A rejected module descriptor no longer refuses the fleet capture:
        // the module's last good entries are carried forward instead. The
        // latch keeps its rows (an old refusal was a rejection too) under
        // names that say what it now records.
        statements: r#"
        ALTER TABLE capture_refusal_latch RENAME TO descriptor_rejection_latch;
        ALTER TABLE descriptor_rejection_latch RENAME COLUMN refusal_count TO rejection_count;
        ALTER TABLE descriptor_rejection_latch RENAME COLUMN last_refused_at TO last_rejected_at;
        ALTER TABLE descriptor_rejection_latch RENAME COLUMN generation_before_refusal TO rejected_generation;
        ALTER TABLE capture_refusal_modules RENAME TO descriptor_rejection_modules;
        "#,
    },
    Migration {
        version: 53,
        // A failed cloud publish must remain visible after a daemon restart.
        statements: r#"
        CREATE TABLE last_publish_failure (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            generation_seq INTEGER NOT NULL CHECK(generation_seq > 0),
            code TEXT NOT NULL CHECK(length(code) > 0),
            at_unix INTEGER NOT NULL CHECK(at_unix >= 0),
            used_bytes INTEGER CHECK(used_bytes IS NULL OR used_bytes >= 0),
            quota_bytes INTEGER CHECK(quota_bytes IS NULL OR quota_bytes >= 0)
        ) STRICT;
        "#,
    },
    Migration {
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
    },
    Migration {
        version: 55,
        statements: r#"
        CREATE TABLE page_db_slab_deaths (
            entry_id TEXT NOT NULL,
            slab_object_id BLOB NOT NULL CHECK(length(slab_object_id) = 16),
            dead_since_ms INTEGER NOT NULL CHECK(dead_since_ms >= 0),
            PRIMARY KEY(entry_id, slab_object_id)
        ) STRICT;
        "#,
    },
    Migration {
        version: 56,
        statements: r#"
        CREATE TABLE publication_sources (
            pub_id BLOB PRIMARY KEY CHECK(length(pub_id)=16),
            sources_json BLOB NOT NULL,
            reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved IN (0,1))
        ) STRICT;
        CREATE TABLE publication_upload_receipts (
            pub_id BLOB NOT NULL CHECK(length(pub_id)=16),
            object_id BLOB NOT NULL CHECK(length(object_id)=16),
            receipt BLOB NOT NULL CHECK(length(receipt)=16),
            PRIMARY KEY(pub_id, object_id)
        ) STRICT;
        "#,
    },
    Migration {
        version: 57,
        statements: r#"
        CREATE TABLE session_upload_receipts_v3 (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            batch_id BLOB NOT NULL CHECK(length(batch_id)=16),
            object_id BLOB NOT NULL CHECK(length(object_id)=16),
            receipt BLOB NOT NULL CHECK(length(receipt)=16),
            PRIMARY KEY(session_ref,batch_id,object_id)
        ) STRICT;
        CREATE TABLE session_activity_v3 (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            written_at_ms INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE session_cas_intents_v3 (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            request BLOB NOT NULL
        ) STRICT;
        "#,
    },
    Migration {
        version: 58,
        // The v3 cloud plane starts from an empty backup and session plane, so
        // this device's copy of the old plane is wiped once. The deletions run
        // in `EngramStore::open` (`wipe_backup_plane_rows`) because their
        // table list is derived from the schema, which SQL here cannot do.
        // This row schedules them; the transaction that performs them removes
        // it, so a crash before that commit wipes again on the next open.
        statements: r#"
        CREATE TABLE backup_plane_wipe_pending (
            id INTEGER PRIMARY KEY CHECK(id = 1)
        ) STRICT;
        INSERT INTO backup_plane_wipe_pending(id) VALUES(1);
        "#,
    },
    Migration {
        version: 59,
        statements: r#"
        CREATE TABLE restore_run_details (
            restore_id BLOB PRIMARY KEY CHECK(length(restore_id) = 16),
            detail_blob BLOB NOT NULL,
            plan_recorded INTEGER NOT NULL DEFAULT 0 CHECK(plan_recorded IN (0,1))
        ) STRICT;
        "#,
    },
    Migration {
        version: 60,
        statements: r#"
        CREATE TABLE backup_wipe_journal (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            account_id BLOB NOT NULL CHECK(length(account_id) = 16),
            record_wire BLOB NOT NULL,
            phase TEXT NOT NULL CHECK(phase IN ('joining','prepared','cloud_complete','local_cleared','complete')),
            result_json TEXT,
            CHECK((phase = 'joining') = (length(record_wire) = 0)),
            CHECK((phase = 'complete') = (result_json IS NOT NULL))
        ) STRICT;
        "#,
    },
];

/// Captured dead-slot observations to apply when the new head is published.
#[derive(Debug, Default)]
pub struct PageDbHeadDeaths {
    /// PageDb entries in the entire new head, including carried entries.
    pub entries: std::collections::BTreeSet<String>,
    pub captured: Vec<PageDbSlabDeaths>,
}

#[derive(Debug)]
pub struct PageDbSlabDeaths {
    pub entry_id: String,
    pub capture_time_ms: u64,
    pub dead_slabs: std::collections::BTreeSet<[u8; 16]>,
}

#[derive(Debug, thiserror::Error)]
pub enum EngramStoreError {
    #[error("store: {0}")]
    Store(StoreError),
    #[error("db: {0}")]
    Db(rusqlite::Error),
    #[error(transparent)]
    Conflict(StoreConflict),
    #[error("invalid stored data: {0}")]
    InvalidData(String),
    #[error("pending legacy control appends: let the older binary finish recovery before upgrading across schema 36")]
    PendingLegacyControlAppends,
}

impl From<StoreError> for EngramStoreError {
    fn from(error: StoreError) -> Self {
        find_conflict(&error)
            .map(Self::Conflict)
            .unwrap_or(Self::Store(error))
    }
}

impl From<rusqlite::Error> for EngramStoreError {
    fn from(error: rusqlite::Error) -> Self {
        find_conflict(&error)
            .map(Self::Conflict)
            .unwrap_or(Self::Db(error))
    }
}

/// SHA-256 over a stream's bytes from offset 0 up to an end offset, finished
/// from the running state stored in the per-record index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStreamDigest {
    /// WAL sequence number of the first record ending at this offset, or zero
    /// when the digest comes from the separately stored signed floor.
    pub seq: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutState {
    Pending,
    Published,
    Aborted,
    Failed,
}

/// Non-secret cut metadata: encoded stream ends and publication/move progress.
/// The `fenced` flag blocks local appends while those ends must stay fixed;
/// items use the shared canonical byte encoding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CutRow {
    pub cut_id: [u8; 16],
    pub items: Vec<u8>,
    pub digest: [u8; 32],
    pub author: [u8; 16],
    pub local: bool,
    pub state: CutState,
    pub publish_sent: bool,
    pub fenced: bool,
    pub abort_requested: bool,
    pub failure: Option<String>,
    pub handoff: BTreeMap<String, String>,
    pub takeover: BTreeMap<String, String>,
    /// Set by the first `cut.handoff`. `handoff` alone cannot say whether a
    /// handoff ran for a cut that names no containers (its map stays empty),
    /// so status and abort read this instead. Rows written before the field
    /// existed always named at least one container, so `false` is correct
    /// for them: their non-empty `handoff` map already records the start.
    #[serde(default)]
    pub handoff_started: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutOutcome {
    Row(CutRow),
    Refused {
        code: String,
        session_ref: Option<[u8; 16]>,
        stream: Option<String>,
        end: Option<u64>,
    },
}
impl CutOutcome {
    fn refused(code: &str) -> Self {
        Self::Refused {
            code: code.into(),
            session_ref: None,
            stream: None,
            end: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorAppend {
    Record(SessionRecordAppend),
    Fenced {
        cut_id: [u8; 16],
        handed_off: bool,
    },
    /// The session's lease row, read in the append transaction, is not
    /// `Active` or `Uncertain`; `None` means the session has no lease row.
    /// Nothing was appended.
    LeaseNotWritable(Option<LeaseState>),
    /// The caller's in-memory write authority (its device lease grant and
    /// container binding) had lapsed when checked inside the append
    /// transaction. Nothing was appended.
    AuthorityLapsed,
}

fn append_record_conn(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    stream: &str,
    from_offset: Option<u64>,
    payload_len: u64,
    frame: &impl Fn(u64) -> Result<Vec<u8>, String>,
) -> rusqlite::Result<SessionRecordAppend> {
    retention::check_stream_capacity(conn, session_ref, stream)?;
    let offset = conn
        .query_row(
            "SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2",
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
    let previous: i64 = conn.query_row(SESSION_WAL_HEAD_SQL, params![session_ref], |r| r.get(0))?;
    let seq = previous
        .checked_add(1)
        .ok_or_else(|| index_error("session sequence overflow"))?;
    conn.execute(
        "INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)",
        params![session_ref, seq, bytes],
    )?;
    record_session_activity_v3(conn, session_ref)?;
    index_session_record(conn, session_ref, seq as u64, &record)?;
    conn.execute("INSERT INTO session_stream_offsets(session_ref,stream,end_offset) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET end_offset=excluded.end_offset", params![session_ref, stream, sql_u64(end)?])?;
    Ok(SessionRecordAppend::Appended {
        seq: seq as u64,
        offset,
        end_offset: end,
    })
}

fn cut_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn record_session_activity_v3(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;
    conn.execute("INSERT INTO session_activity_v3(session_ref,written_at_ms) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET written_at_ms=MAX(written_at_ms,excluded.written_at_ms)", params![session, now])?;
    Ok(())
}

fn insert_session_receipt_v3(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    proof: &engram_core::cloud::v3::session::Uploaded,
) -> rusqlite::Result<()> {
    let changed = conn.execute("INSERT INTO session_upload_receipts_v3(session_ref,batch_id,object_id,receipt) VALUES(?1,?2,?3,?4) ON CONFLICT(session_ref,batch_id,object_id) DO UPDATE SET receipt=excluded.receipt WHERE receipt=excluded.receipt", params![session, proof.batch_id.0, proof.object_id.0, proof.receipt.0])?;
    if changed != 1 {
        return Err(store_conflict("session upload receipt conflict"));
    }
    Ok(())
}

fn cut_load(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<Option<CutRow>> {
    let data: Option<Vec<u8>> = conn
        .query_row(
            "SELECT data FROM session_cuts WHERE cut_id=?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    data.map(|v| serde_json::from_slice(&v).map_err(|e| index_error(&e.to_string())))
        .transpose()
}
fn cut_save(conn: &rusqlite::Connection, row: &CutRow) -> rusqlite::Result<()> {
    let data = serde_json::to_vec(row).map_err(|e| index_error(&e.to_string()))?;
    conn.execute("INSERT INTO session_cuts(cut_id,data) VALUES(?1,?2) ON CONFLICT(cut_id) DO UPDATE SET data=excluded.data", params![row.cut_id, data])?;
    Ok(())
}
fn cut_items(row: &CutRow) -> rusqlite::Result<Vec<engram_core::cut::CutItem>> {
    engram_core::cut::decode_items(&row.items).map_err(|e| index_error(&e.to_string()))
}
fn cut_fence(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<([u8; 16], bool)>> {
    let latch: Option<Vec<u8>> = conn
        .query_row(
            "SELECT cut_id FROM session_handed_off WHERE session_ref=?1",
            params![session],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = latch {
        return Ok(Some((
            id.try_into().map_err(|_| index_error("bad cut latch"))?,
            true,
        )));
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

#[cfg(test)]
thread_local! { static CUT_ADMISSION_INTERLEAVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None); }
fn cut_admission_interleave() {
    #[cfg(test)]
    CUT_ADMISSION_INTERLEAVE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

fn index_error(message: &str) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(message.to_owned())))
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
fn index_session_record(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
) -> Result<(), rusqlite::Error> {
    let Some(running) = session_record_running_state(conn, session_ref, seq, frame)? else {
        return Ok(());
    };
    insert_session_record_index(conn, session_ref, seq, frame, &running)
}

fn session_record_running_state(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
) -> rusqlite::Result<Option<engram_core::session_index::RunningSha256>> {
    let floor = retention::floor_state(conn, session_ref, frame.stream)?;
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
            "SELECT end_offset,sha_chaining,sha_tail FROM session_record_index
             WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND seq<?4 ORDER BY seq DESC LIMIT 1",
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

fn insert_session_record_index(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
    running: &engram_core::session_index::RunningSha256,
) -> rusqlite::Result<()> {
    let end_offset =
        i64::try_from(running.len()).map_err(|_| index_error("session stream offset overflow"))?;
    conn.execute(
        "INSERT INTO session_record_index(session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
         VALUES(?1,?2,?3,?4,?5,?6,?7)",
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRecordAppend {
    Appended {
        seq: u64,
        offset: u64,
        end_offset: u64,
    },
    OffsetMismatch {
        expected_offset: u64,
    },
}

/// The ten §16.2 lease states as stored. Conversions are total in both
/// directions so a bad row is unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Inactive,
    Active,
    Uncertain,
    LocalOnly,
    Handoff,
    TakeoverVerify,
    Ambiguous,
    AcquireAmbiguous,
    Parked,
    Forked,
}

/// Durable representation of the publication axis. It is separate from the
/// lease state because a healthy lease may be unable to publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeasePubOk {
    Ok,
    QuotaBlocked,
    EntitlementBlocked,
    CorruptParked,
}

impl LeasePubOk {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::QuotaBlocked => "quota_blocked",
            Self::EntitlementBlocked => "entitlement_blocked",
            Self::CorruptParked => "corrupt_parked",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "ok" => Self::Ok,
            "quota_blocked" => Self::QuotaBlocked,
            "entitlement_blocked" => Self::EntitlementBlocked,
            "corrupt_parked" => Self::CorruptParked,
            _ => return None,
        })
    }
}

impl LeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Active => "active",
            Self::Uncertain => "uncertain",
            Self::LocalOnly => "local_only",
            Self::Handoff => "handoff",
            Self::TakeoverVerify => "takeover_verify",
            Self::Ambiguous => "ambiguous",
            Self::AcquireAmbiguous => "acquire_ambiguous",
            Self::Parked => "parked",
            Self::Forked => "forked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "inactive" => Self::Inactive,
            "active" => Self::Active,
            "uncertain" => Self::Uncertain,
            "local_only" => Self::LocalOnly,
            "handoff" => Self::Handoff,
            "takeover_verify" => Self::TakeoverVerify,
            "ambiguous" => Self::Ambiguous,
            "acquire_ambiguous" => Self::AcquireAmbiguous,
            "parked" => Self::Parked,
            "forked" => Self::Forked,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseLossCause {
    Expired,
    ForeignHolder,
}

impl LeaseLossCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::ForeignHolder => "foreign_holder",
        }
    }
}

/// A durable lease row (§16.2 / gate-4 S3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRow {
    pub session_ref: [u8; 16],
    pub state: LeaseState,
    pub classification_term: Option<u64>,
    pub classification_token_hash: Option<[u8; 32]>,
    pub classification_cloud_durable: Option<bool>,
    pub pub_ok: LeasePubOk,
    pub last_token_hash: Option<[u8; 32]>,
    pub acquire_id: Option<[u8; 16]>,
    pub ack_through_seq: u64,
    /// Local-clock deadline derived from the server's remaining lease lifetime;
    /// after an uncertain renewal, this survives restart to bound authority.
    pub renewal_deadline_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRootRow {
    pub session_ref: [u8; 16],
    pub last_verified_token_hash: [u8; 32],
    pub token_seq: u64,
}

/// The mechanism-level chunking policy recorded for a generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChunkPolicy {
    #[default]
    ContentDefined,
    Fixed256K,
}

impl ChunkPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContentDefined => "cdc",
            Self::Fixed256K => "fixed-256k",
        }
    }

    fn parse(value: &str) -> Result<Self, rusqlite::Error> {
        match value {
            "cdc" => Ok(Self::ContentDefined),
            "fixed-256k" => Ok(Self::Fixed256K),
            _ => Err(invalid_fold_data("unknown stored chunk policy")),
        }
    }
}

/// A sequence reserved durably before its generation is signed.
///
/// Fields stay private so a completed generation can only consume a reservation
/// minted by [`EngramStore::reserve_generation`].
#[derive(Debug)]
pub struct GenerationReservation {
    device_seq: u64,
    parent_commit_hash: Option<[u8; 32]>,
}

impl GenerationReservation {
    pub const fn device_seq(&self) -> u64 {
        self.device_seq
    }

    pub const fn parent_commit_hash(&self) -> Option<[u8; 32]> {
        self.parent_commit_hash
    }
}

/// The capture code path that emitted a skip persisted with the generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationCaptureSkipCause {
    EntorhinalUnavailable,
    EntorhinalRefused,
    EntorhinalMalformed,
    RepoRootMissing,
    RepoPathMissing,
    RepoInvalidInclude,
    RepoUntrackedInclude,
    ManifestUploadLimit,
    RepoOverBackupLimit,
    ExcludedRootSymlink,
    ExcludedPathAbsent,
    NonRegularFilesystemEntry,
    UnrepresentableItemPath,
    UnimplementedMechanism,
    WorkspaceLinkedWorktree,
    WorkspaceNotGitCheckout,
    WorkspaceSymlink,
    WorkspaceUnavailable,
    WorkspaceUnreadable,
    WorkspaceInvalidName,
    /// The entry's module descriptor was rejected, so the module was not
    /// captured; the skip row names the module and the entries carried forward
    /// unchanged from an earlier generation in its place.
    DescriptorRejected,
    /// A portable entry's declared source did not exist at capture time. The
    /// entry was not captured; the row says whether its last good copy from
    /// an earlier generation was carried forward in its place.
    PortableSourceAbsent,
    /// A PageDb entry's `exclude_tables` could not be emptied in the captured
    /// snapshot (for example, a kept table has a foreign key into an excluded
    /// one). The entry was not captured; the row names the refusal and says
    /// whether its last good copy was carried forward in its place.
    PageDbExclusionRefused,
    /// A cause written by a newer build. Skips are stored inside each
    /// generation row, so without this an older build (after a rollback)
    /// would fail to read the whole generation over one unknown word.
    #[serde(other)]
    Unrecognized,
}

impl GenerationCaptureSkipCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntorhinalUnavailable => "entorhinal_unavailable",
            Self::EntorhinalRefused => "entorhinal_refused",
            Self::EntorhinalMalformed => "entorhinal_malformed",
            Self::RepoRootMissing => "repo_root_missing",
            Self::RepoPathMissing => "repo_path_missing",
            Self::RepoInvalidInclude => "repo_invalid_include",
            Self::RepoUntrackedInclude => "repo_untracked_include",
            Self::ManifestUploadLimit => "manifest_upload_limit",
            Self::RepoOverBackupLimit => "repo_over_backup_limit",
            Self::ExcludedRootSymlink => "excluded_root_symlink",
            Self::ExcludedPathAbsent => "excluded_path_absent",
            Self::NonRegularFilesystemEntry => "non_regular_filesystem_entry",
            Self::UnrepresentableItemPath => "unrepresentable_item_path",
            Self::UnimplementedMechanism => "unimplemented_mechanism",
            Self::WorkspaceLinkedWorktree => "workspace_linked_worktree",
            Self::WorkspaceNotGitCheckout => "workspace_not_git_checkout",
            Self::WorkspaceSymlink => "workspace_symlink",
            Self::WorkspaceUnavailable => "workspace_unavailable",
            Self::WorkspaceUnreadable => "workspace_unreadable",
            Self::WorkspaceInvalidName => "workspace_invalid_name",
            Self::DescriptorRejected => "descriptor_rejected",
            Self::PortableSourceAbsent => "portable_source_absent",
            Self::PageDbExclusionRefused => "page_db_exclusion_refused",
            Self::Unrecognized => "unrecognized",
        }
    }
}

/// One omission attributed to a declared entry while capturing a generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationCaptureSkip {
    pub entry_id: String,
    pub cause: GenerationCaptureSkipCause,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_limit: Option<RepoBackupLimitSkip>,
}

/// Object-cap measurements for a repo path omitted from a capture.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoBackupLimitSkip {
    pub checkout_path: String,
    pub included_path: String,
    pub projected_objects: u64,
    pub limit: u64,
    pub carried: bool,
}

/// Fresh capture accounting for an entry.
///
/// "New" means sealed fresh into staging during this capture: objects in this
/// entry's closure that were not satisfied by the dedup map (for chunks), by
/// the previous page map (for PageDb slabs and map objects), or by parent-head
/// pack reuse (for filetree packing), and `new_bytes` is their total wire
/// (ciphertext) bytes.
///
/// Note that "new at capture" is measured locally before publication and can
/// differ from what the cloud's claim step later classifies as Upload vs Reuse
/// (for example, if another device published the same object concurrently, or
/// an earlier failed publication left unreferenced objects in cloud storage).
/// It must not be read as the upload count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationEntryNew {
    #[serde(alias = "newObjects")]
    pub new_objects: u64,
    #[serde(alias = "newBytes")]
    pub new_bytes: u64,
}

/// Closure occupancy and reuse recorded atomically with a generation. `objects`
/// and `entry_objects` come from the single projection used to decide which
/// objects capture may include.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationClosureAccounting {
    pub objects: u64,
    pub entry_objects: BTreeMap<String, u64>,
    pub reused_objects: u64,
    pub entry_new: Option<BTreeMap<String, GenerationEntryNew>>,
    pub new_objects: Option<u64>,
    pub new_bytes: Option<u64>,
}

/// One generation-ledger row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationRow {
    pub device_seq: u64,
    pub pub_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub manifest_object_id: [u8; 16],
    /// Epoch whose BMK sealed this generation's manifest and chunks.
    /// Legacy rows default to epoch zero during migration.
    pub key_epoch: u32,
    pub chunk_policy: ChunkPolicy,
    /// The authenticated commit-body entry inventory, retained independently
    /// of the upload loop so accounting disagreements can fail closed.
    pub entry_count: u64,
    /// Wire bytes present in the generation's complete staged inventory,
    /// including reused objects whose lengths were known from the dedup map.
    pub staged_bytes: u64,
    /// Wire bytes in the publication upload set. NULL for legacy rows and
    /// incomplete publications; those rows are deliberately unknown.
    pub uploaded_bytes: Option<u64>,
    pub uploaded_objects: Option<u64>,
    /// Runtime omissions observed for this generation. `None` means the
    /// generation predates this measurement; `Some(vec![])` is measured-clean.
    pub capture_skips: Option<Vec<GenerationCaptureSkip>>,
    /// `DataRef`s sealed into this generation's manifest body, counted from
    /// the manifest itself at capture time. `None` means the generation
    /// predates this accounting: unknown occupancy, never a measured zero.
    pub generation_closure_objects: Option<u64>,
    /// The same count as `generation_closure_objects`, broken down by entry so the
    /// largest consumers of the reference budget can be named. Written
    /// together with `generation_closure_objects` or not at all.
    pub generation_closure_entries: Option<BTreeMap<String, u64>>,
    /// Distinct closure objects satisfied by reuse rather than a new upload.
    /// `None` means the generation predates this observable.
    pub reused_objects: Option<u64>,
    /// Capture time used to calculate the time between generations and derive
    /// publication interval trends.
    pub created_at: u64,
    pub published: bool,
    /// Objects in this generation's closure that this capture sealed fresh
    /// (not reused from the dedup map / previous page map / previous pack lookup).
    /// `None` means the generation predates this measurement.
    pub new_objects: Option<u64>,
    /// Total wire (ciphertext) bytes of `new_objects`.
    /// `None` means the generation predates this measurement.
    pub new_bytes: Option<u64>,
    /// Per-entry breakdown of fresh objects and ciphertext bytes.
    /// `None` means the generation predates this measurement.
    pub entry_new: Option<BTreeMap<String, GenerationEntryNew>>,
}

/// Durable identity of a generation whose ledger row was retired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationRetirementTombstone {
    pub device_seq: u64,
    pub pub_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub retired_at: u64,
    pub cause: String,
}

/// A device manifest head usable as the parent and expected CAS value of a
/// freshly planned generation, whether its full generation row still exists or
/// only an observed-landed retirement tombstone remains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationHead {
    pub device_seq: u64,
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

/// Counts used by status and health without loading generation payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenerationStats {
    pub staged: u64,
    pub staged_unpublished: u64,
    pub last_published: Option<u64>,
    /// Unix seconds of the most recent completed publication. `None` means no
    /// generation has ever reached the cloud — an honest absence, distinct
    /// from a publish long ago.
    pub last_publish_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorRejectionModule {
    pub module_id: String,
    pub reason: String,
}

/// The durable record of fleet captures that met a rejected module
/// descriptor. A rejected module does not stop the capture; its last good
/// entries are carried forward, and this record is what keeps that loud
/// until a capture runs with every descriptor valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorRejectionStatus {
    /// `backup.run` calls that met at least one rejected descriptor (a
    /// stale-dedup recapture inside one call is not counted again).
    pub count: u64,
    pub last_rejected_at: i64,
    /// Where the latest rejection sits: the newest generation that existed
    /// when it was recorded, moved to the generation that carried the rejected
    /// modules forward once that capture marks it. `None` when no generation
    /// existed yet.
    pub rejected_generation: Option<u64>,
    /// The newest generation captured at all.
    pub newest_generation: Option<u64>,
    pub modules: Vec<DescriptorRejectionModule>,
}

impl DescriptorRejectionStatus {
    /// True until a generation newer than the latest rejected one exists.
    /// Such a generation was captured without recording a rejection, which
    /// only happens when every descriptor parsed.
    pub fn active(&self) -> bool {
        match (self.rejected_generation, self.newest_generation) {
            (Some(rejected), Some(newest)) => newest <= rejected,
            (None, Some(_)) => false,
            (_, None) => true,
        }
    }
}

/// A restore-journal row (§9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRow {
    pub restore_id: [u8; 16],
    pub entry_id: String,
    pub state: String,
    pub detail_blob: Option<Vec<u8>>,
}

/// One restore run as a whole: the distinct states its entries are in and the
/// newest `updated_at` of any of its rows. When every entry is Committed, that
/// newest time is when the run finished committing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRunSummary {
    pub restore_id: [u8; 16],
    pub states: std::collections::BTreeSet<String>,
    pub last_updated_at: i64,
}

/// Durable cross-module restore run. The command id and resolved participant
/// plan digest are persisted before any owner call so a response-loss retry can
/// safely replay only the same run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreUnitRow {
    pub run_id: [u8; 16],
    pub kind: String,
    pub unit_id: String,
    pub generation: u64,
    pub command_id: [u8; 16],
    pub participant_plan_digest: Option<[u8; 32]>,
    pub state: String,
    pub owner_outcomes_json: Vec<u8>,
    pub created_at: i64,
}

/// The one active request retained by an unenrolled device.  The secret
/// arrays are needed after restart to finish the user-mediated exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnrollmentRow {
    pub account_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub request_blob: Vec<u8>,
    pub ephemeral_secret: [u8; 32],
    pub device_seed: [u8; 32],
}

/// Durable approver-side challenge state.  The responder secret remains in
/// the store until a confirmed intent takes ownership of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentChallengeRow {
    pub challenge_id: [u8; 32],
    pub account_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub request_blob: Vec<u8>,
    pub challenge_blob: Vec<u8>,
    pub responder_ephemeral_secret: [u8; 32],
    pub transcript_hash: [u8; 32],
    pub responder_signing_public: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
}

/// Confirmed enrollment intent.  This is the only state from which approval
/// retry is allowed; roster membership alone is never a resume signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentIntentRow {
    pub challenge_id: [u8; 32],
    pub account_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub request_blob: Vec<u8>,
    pub challenge_blob: Vec<u8>,
    pub responder_ephemeral_secret: [u8; 32],
    pub transcript_hash: [u8; 32],
    pub responder_signing_public: [u8; 32],
    pub initiator_signing_public: [u8; 32],
    pub initiator_ephemeral_public: [u8; 32],
    pub expected_head: [u8; 32],
    pub expected_seq: u64,
    pub new_pseudonym: [u8; 16],
    pub record_wire: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
}

impl Drop for PendingEnrollmentRow {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ephemeral_secret.zeroize();
        self.device_seed.zeroize();
    }
}

impl Drop for EnrollmentChallengeRow {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.responder_ephemeral_secret.zeroize();
    }
}

impl Drop for EnrollmentIntentRow {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.responder_ephemeral_secret.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecoveryConfirm {
    pub account_id: [u8; 16],
    pub code_hash: [u8; 32],
    pub key_epoch: u32,
    /// Non-secret input to device-keyed recovery-code derivation. Key epoch zero
    /// identifies genesis; positive epochs identify rotation. Rows written before
    /// migration 18 have no seed, so retries report pending confirmation without
    /// fabricating a code that was never journaled.
    pub derivation_seed: Option<[u8; 32]>,
    pub reset_record: Option<Vec<u8>>,
    pub rekey_record: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingPurge {
    pub account_id: [u8; 16],
}

/// Durable identity and completion boundary of one operator-confirmed wipe.
/// Kept by the local backup wipe, forgotten with the account on purge/unenroll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupWipeJournal {
    pub account_id: [u8; 16],
    pub record_wire: Vec<u8>,
    pub phase: String,
    pub result_json: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationWalState {
    Prepared,
    RecordCommitted,
    Applied,
}

impl RotationWalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "PREPARED",
            Self::RecordCommitted => "RECORD_COMMITTED",
            Self::Applied => "APPLIED",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "PREPARED" => Self::Prepared,
            "RECORD_COMMITTED" => Self::RecordCommitted,
            "APPLIED" => Self::Applied,
            _ => return None,
        })
    }

    fn can_advance(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Prepared, Self::RecordCommitted) | (Self::RecordCommitted, Self::Applied)
        )
    }
}

/// A rotation's immutable derivation input and signed intent. The row contains
/// no BMK, recovery seed, or recovery code; those require the device seed held
/// by the module keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationWalRow {
    pub derivation_seed: [u8; 32],
    pub new_epoch: u32,
    pub control_record: Vec<u8>,
    pub state: RotationWalState,
}

/// A capture completed locally, but immutable cloud uploads need another drain
/// attempt. The latch retains this diagnosis without counting a capture strike.
pub const TRANSIENT_PUBLISH_UPLOAD_CODE: &str = "publish_upload_transient";

/// The cloud finished a repeat backup wipe's pages but keeps v3 backup routes
/// closed until upload receipts issued before the wipe expire. Captures keep
/// staging locally; the attempt is not a capture failure.
pub const BACKUP_WIPE_DRAINING_PUBLISH_CODE: &str = "publish_backup_wipe_draining";

/// Publication waits for a backup wipe: this device holds an unfinished wipe
/// journal, or the cloud answered `backup_wipe_required` or
/// `backup_wipe_in_progress`. Captures keep staging locally and publish once
/// the wipe completes; the attempt is not a capture failure.
pub const BACKUP_WIPE_PENDING_PUBLISH_CODE: &str = "publish_backup_wipe_pending";

/// The capture loop ran and found no module catalog or declared repository
/// to capture. Nothing failed, so the latch records the attempt (its time is
/// the proof that the loop is running) without counting a capture strike.
pub const NOTHING_TO_CAPTURE_CODE: &str = "nothing_to_capture";

/// The cloud refused to let the staged generation reuse an object it no
/// longer holds for this device. The generation was retired and its dedup
/// rows evicted, so the next capture plans without them; the capture itself
/// did not fail. Like an idle tick, it neither adds a strike nor clears the
/// strikes real failures earned. The module bounds a sequence of these that
/// does not converge and reports it as a failure under its own code.
pub const STALE_DEDUP_PLAN_CODE: &str = "stale_dedup_plan";

/// Logical capture I/O measured without adding reads to the capture path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureAttemptCost {
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// Who started a capture attempt.
///
/// The latch keeps one row, not a history, so the only way its streak can be
/// attributed is for the row to say who drove the attempts. The distinction
/// that matters is which starts are governed by the capture ceiling: the
/// automatic scheduler's are, and an attempt started by hand through the
/// management surface is not. Without it a streak longer than the ceiling is
/// equally well explained by "the ceiling failed" and by "someone ran backup.run
/// past it", and those call for opposite responses.
///
/// Every entry point must state its own value at the point the attempt begins.
/// Deriving it downstream from request parameters would reproduce the guess this
/// type exists to remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureCaller {
    /// The module's own scheduler, on its cadence, with no one asking. These are
    /// the attempts the capture-failure ceiling governs, so a streak of them is
    /// the loop failing on its own.
    Scheduler,
    /// A human or a tool, through the management surface (`backup.run`). These
    /// bypass the ceiling by design, so they are what explains a streak that runs
    /// past it.
    Management,
    /// No caller was recorded: a row written before the caller column existed, or
    /// a value written by a newer binary that this one does not recognize.
    /// Absence is reported rather than resolved to a real caller, because a
    /// fabricated attribution is worse than a missing one.
    Unknown,
}

impl CaptureCaller {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scheduler => "scheduler",
            Self::Management => "management",
            Self::Unknown => "unknown",
        }
    }

    /// `None` for a stored string this binary does not know, which the read path
    /// turns into [`CaptureCaller::Unknown`] rather than a plausible guess.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "scheduler" => Self::Scheduler,
            "management" => Self::Management,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// How one scheduled restorability check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduledVerifyOutcome {
    /// Every sampled object was fetched, opened and matched its reference.
    Ok,
    /// At least one object failed; the row lists the first few failures.
    Failed,
    /// The check ran but could not reach a verdict (for example the manifest
    /// could not be read, or nothing was checked).
    Inconclusive,
    /// The check did not run; `skip_reason` says why. Never a pass.
    Skipped,
    /// A stored value this binary does not recognise.
    Unknown,
}

impl ScheduledVerifyOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Inconclusive => "inconclusive",
            Self::Skipped => "skipped",
            Self::Unknown => "unknown",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "ok" => Self::Ok,
            "failed" => Self::Failed,
            "inconclusive" => Self::Inconclusive,
            "skipped" => Self::Skipped,
            _ => Self::Unknown,
        }
    }
}

/// One recorded scheduled restorability check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledVerifyRow {
    /// Unix seconds when the attempt was made.
    pub attempted_at: u64,
    pub outcome: ScheduledVerifyOutcome,
    /// The generation checked; `None` when the attempt was skipped before one
    /// was chosen.
    pub generation: Option<u64>,
    /// Where the objects were read from (`cloud` for scheduled checks).
    pub source: Option<String>,
    /// The verify's own scope label, stating what was and was not checked.
    pub scope: Option<String>,
    pub objects_checked: Option<u64>,
    /// Counts of successfully checked data objects by envelope encoding.
    pub encodings_json: Option<Vec<u8>>,
    pub failure_count: u64,
    /// The first few failures as a JSON array, as `backup.verify` reported them.
    pub failures_json: Option<Vec<u8>>,
    pub skip_reason: Option<String>,
}

/// How many scheduled-verify rows are kept. Enough to see a pattern across a
/// few weeks of daily checks and a burst of skipped retries, small enough that
/// the table never needs its own maintenance.
const SCHEDULED_VERIFY_HISTORY: i64 = 64;

/// The most recent capture attempt: what it returned and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureAttemptRow {
    /// `None` when the attempt succeeded.
    pub outcome_code: Option<String>,
    pub detail: Option<String>,
    pub attempted_at: u64,
    pub consecutive_failures: u64,
    pub streak_started_at: Option<u64>,
    pub measured_attempts: u64,
    pub streak_bytes_read: Option<u64>,
    pub streak_bytes_written: Option<u64>,
    pub last_bytes_read: Option<u64>,
    pub last_bytes_written: Option<u64>,
    /// Scheduler retry witness for the environment in which the last failure
    /// occurred. A changed witness admits one automatic recovery probe.
    pub attempt_environment: Option<[u8; 32]>,
    /// Last live phase copied before a failed terminal write clears `phase`.
    pub failure_phase: Option<String>,
    /// A staged publication can resolve a capture attempt that failed only in its
    /// cloud half. This records that recovery without calling publish a capture.
    pub recovered_at: Option<u64>,
    pub recovery_reason: Option<String>,
    /// Who started the attempt these fields describe. `Unknown` for a row that
    /// predates the column or carries a caller this binary does not know.
    pub caller: CaptureCaller,
    /// The phase a run is in RIGHT NOW, or `None` when nothing is running.
    ///
    /// Load-bearing for reading the fields above: while this is `Some`, they
    /// describe the PREVIOUS attempt, not the run in flight.
    pub phase: Option<String>,
    pub phase_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterFoldState {
    pub session_ref: [u8; 16],
    pub barrier_count: u64,
    pub tail_bytes: u64,
    pub last_fold_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationReservationRow {
    pub pub_id: [u8; 16],
    pub bytes: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationAttemptRow {
    pub generation_seq: u64,
    pub pub_id: [u8; 16],
    pub attempt: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationClaimBatchRow {
    pub pub_id: [u8; 16],
    pub batch_seq: u64,
    pub claims_json: Vec<u8>,
    pub reply_json: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationProgressRow {
    pub generation_seq: u64,
    pub expires_at: u64,
    pub claimed_batches: u64,
    pub uploaded_batches: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastPublishFailureRow {
    pub generation_seq: u64,
    pub code: String,
    pub at: u64,
    pub used_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProtectedUnionRow {
    pub session_ref: [u8; 16],
    pub token_object_id: [u8; 16],
    pub token_seq: u64,
    pub roots: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingTailClaimRow {
    pub session_ref: [u8; 16],
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub object_id: [u8; 16],
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub account_generation: u64,
    pub key_epoch: u64,
}

/// Immutable wire and plaintext identity of a completed tail. The recorded
/// epoch is used on re-adoption, even if the current write epoch has changed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompletedTailUploadRow {
    pub claim: PendingTailClaimRow,
    pub raw_len: u64,
    pub raw_b3: [u8; 32],
    /// Sealed object binding, distinct from the pending claim's WAL binding.
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCasRetryV3 {
    FreshToken,
    FreshClaims,
}

/// Every field sent when re-claiming an object, plus its local sealing keyset.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriterFoldObject {
    pub object_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub object_type: u8,
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub raw_len: u64,
    pub raw_b3: [u8; 32],
    pub key_epoch: u64,
    pub account_generation: u64,
    /// Metadata is replayed verbatim; record objects are rebuilt from the WAL.
    pub sealed_metadata: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriterFoldMembership {
    pub index_id: [u8; 16],
    pub level: u8,
    pub child_count: u64,
    pub set_digest: [u8; 32],
    /// Exact binary registration rows, including each child's kind.
    pub rows: Vec<u8>,
}

/// Saved object identities, metadata bytes, and registration rows let a retry
/// publish the same fold over (covered_through, last_seq] without new objects.
/// The database row's session_ref supplies the session id for every claim.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriterFoldPlan {
    #[serde(default)]
    pub kind: WriterFoldKind,
    #[serde(default = "retention::legacy_plane_version")]
    pub plane_version: u64,
    #[serde(default)]
    pub confirmed_state: Option<SessionConfirmedState>,
    #[serde(default)]
    pub dropped_entries: Vec<engram_core::commit::SessionIndexEntryV2>,
    #[serde(default)]
    pub written_summaries: Vec<engram_core::commit::SessionIndexEntryV2>,
    #[serde(default)]
    pub bytes_verified: std::collections::BTreeSet<[u8; 16]>,
    #[serde(default)]
    pub next_compaction_seq: Option<u64>,
    pub covered_through: u64,
    pub last_seq: u64,
    pub retention_floor: u64,
    pub lease_term: u64,
    pub account_generation: u64,
    pub token_seq: u64,
    pub token_header_hash: [u8; 32],
    pub signed_token_header: Vec<u8>,
    pub objects: Vec<WriterFoldObject>,
    pub memberships: Vec<WriterFoldMembership>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterFoldWatermarks {
    pub covered_through: u64,
    pub retention_floor: u64,
    pub completed_token_seq: u64,
    pub completed_header_hash: [u8; 32],
}

// Keep the persisted full-plan tag stable across process restarts.
#[derive(serde::Serialize, serde::Deserialize)]
enum StoredWriterFold {
    Plan(WriterFoldPlan),
}

pub struct PublishedHistory {
    pub recent: Vec<GenerationRow>,
    pub sample_count: usize,
    pub intervals_valid: bool,
}

pub struct EngramStore {
    inner: std::sync::Arc<SqliteStore>,
    enrollment_generation: Option<i64>,
    session_changes: std::sync::Arc<session_changes::SessionChanges>,
}

mod session_changes;
mod session_local_state;
pub use session_changes::SessionChangeSubscription;
/// A persisted dedup map read back from its chunk rows: the object id it was
/// sealed under, the chunk bodies in sequence order, and the plaintext digest
/// the writer recorded.
///
/// Named because the tuple is what a reader has to reason about -- three
/// values whose ORDER is the only thing distinguishing two `[u8; 16]`-shaped
/// mistakes from each other.
pub type StoredDedupMap = ([u8; 16], Vec<Vec<u8>>, [u8; 32]);

const LEASE_SELECT: &str = "SELECT session_ref, state, classification_term, classification_token_hash, classification_cloud_durable, last_token_hash, acquire_id, ack_through_seq, pub_ok, renewal_deadline_unix_ms FROM lease_state";

fn decode_lease_row(r: &rusqlite::Row<'_>) -> Result<LeaseRow, rusqlite::Error> {
    Ok(LeaseRow {
        session_ref: fixed_bytes::<16>(r.get(0)?, "lease session reference must be 16 bytes")?,
        state: LeaseState::parse(&r.get::<_, String>(1)?)
            .ok_or(invalid_fold_data("unknown stored lease state"))?,
        classification_term: r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
        classification_token_hash: r
            .get::<_, Option<Vec<u8>>>(3)?
            .map(|v| fixed_bytes::<32>(v, "classification hash must be 32 bytes"))
            .transpose()?,
        classification_cloud_durable: r.get::<_, Option<i64>>(4)?.map(|v| v != 0),
        last_token_hash: r
            .get::<_, Option<Vec<u8>>>(5)?
            .map(|v| fixed_bytes::<32>(v, "token hash must be 32 bytes"))
            .transpose()?,
        acquire_id: r
            .get::<_, Option<Vec<u8>>>(6)?
            .map(|v| fixed_bytes::<16>(v, "acquire id must be 16 bytes"))
            .transpose()?,
        ack_through_seq: r.get::<_, i64>(7)? as u64,
        pub_ok: LeasePubOk::parse(&r.get::<_, String>(8)?)
            .ok_or(invalid_fold_data("unknown stored publication status"))?,
        renewal_deadline_unix_ms: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
    })
}

fn clear_publication_rows(
    conn: &rusqlite::Connection,
    device_seq: u64,
) -> Result<(), rusqlite::Error> {
    for table in [
        "publication_claim_batches",
        "publication_reservations",
        "publication_sources",
        "publication_upload_receipts",
    ] {
        conn.execute(&format!("DELETE FROM {table} WHERE pub_id IN (SELECT pub_id FROM generations WHERE device_seq = ?1 UNION SELECT pub_id FROM publication_attempts WHERE generation_seq = ?1)"), params![sql_u64(device_seq)?])?;
    }
    // Test hook: exit without unwinding between deleting a retired
    // generation's reservations and deleting its publication attempts, so the
    // test can reopen the store and check that the whole retirement
    // transaction rolled back and can be retried with the same identities.
    #[cfg(test)]
    if std::env::var_os("ENGRAM_RETIREMENT_CRASH_DIR").is_some() {
        std::process::exit(73);
    }
    conn.execute(
        "DELETE FROM publication_attempts WHERE generation_seq = ?1",
        params![sql_u64(device_seq)?],
    )?;
    Ok(())
}

/// Delete one session's v3 cloud-authority rows (upload receipts, last write
/// time, unsent CAS request), or every session's when `session` is `None`.
fn clear_session_authority_v3_rows(
    conn: &rusqlite::Connection,
    session: Option<[u8; 16]>,
) -> Result<(), rusqlite::Error> {
    for table in [
        "session_upload_receipts_v3",
        "session_activity_v3",
        "session_cas_intents_v3",
    ] {
        match session {
            Some(session) => conn.execute(
                &format!("DELETE FROM {table} WHERE session_ref=?1"),
                params![session],
            )?,
            None => conn.execute(&format!("DELETE FROM {table}"), [])?,
        };
    }
    Ok(())
}

/// Every table in the store that is not owned by `cortexkit-store` itself.
fn module_tables(conn: &rusqlite::Connection) -> Result<Vec<String>, rusqlite::Error> {
    let mut statement = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' \
         AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(tables
        .into_iter()
        .filter(|table| !table.starts_with(STORE_OWNED_TABLE_PREFIX))
        .collect())
}

fn has_session_ref_column(
    conn: &rusqlite::Connection,
    table: &str,
) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name='session_ref')",
        params![table],
        |row| row.get(0),
    )
}

/// The tables the daemon half of the backup wipe empties, in deletion order.
///
/// Every table must be either kept or wiped: an unclassified table refuses
/// the wipe rather than guessing, so a table a later migration adds without a
/// `session_ref` column has to be placed in one of the lists above.
fn backup_wipe_tables(conn: &rusqlite::Connection) -> Result<Vec<String>, rusqlite::Error> {
    let mut session_tables = Vec::new();
    for table in module_tables(conn)? {
        let listed = BACKUP_WIPE_KEPT_TABLES.contains(&table.as_str())
            || BACKUP_WIPE_PLANE_TABLES.contains(&table.as_str())
            || BACKUP_WIPE_SESSION_TABLES.contains(&table.as_str())
            || CUT_COORDINATION_TABLES.contains(&table.as_str());
        if listed {
            continue;
        }
        if !has_session_ref_column(conn, &table)? {
            return Err(store_conflict("backup_wipe_unclassified_table"));
        }
        session_tables.push(table);
    }
    // Cut children before `session_cuts`, which they reference; then the
    // derived per-session tables, and the backup plane last.
    Ok(CUT_COORDINATION_TABLES
        .iter()
        .chain(BACKUP_WIPE_SESSION_TABLES.iter())
        .map(|table| (*table).to_string())
        .chain(session_tables)
        .chain(
            BACKUP_WIPE_PLANE_TABLES
                .iter()
                .map(|table| (*table).to_string()),
        )
        .collect())
}

/// The daemon half of the backup wipe: forget this device's copy of the
/// backup and session plane that the cloud wipe deletes, and restart the
/// sequences that must agree with the emptied cloud.
///
/// After the cloud wipe the account has no generation, so the next one this
/// device signs is rank 1 (`reserved_through` 0). Its publication journal is
/// empty, and the Worker admits a journal append only at `seq == tail + 1`,
/// starting from 0 when there is no tail, so the journal cursor row is
/// deleted and reads as `(0, zero id)` again. `captured_through` restarts with
/// the ranks it is compared against. The enrolment fence is unchanged: the
/// device stays enrolled to the same account.
fn wipe_backup_plane_rows(conn: &rusqlite::Connection) -> Result<(), rusqlite::Error> {
    let tables = backup_wipe_tables(conn)?;
    clear_session_authority_v3_rows(conn, None)?;
    for table in tables {
        conn.execute(&format!("DELETE FROM \"{table}\""), [])?;
    }
    conn.execute(
        "UPDATE generation_seq_watermark SET reserved_through=0, captured_through=0 WHERE id=1",
        [],
    )?;
    conn.execute("DELETE FROM sqlite_sequence WHERE name='generations'", [])?;
    conn.execute("DELETE FROM backup_plane_wipe_pending", [])?;
    Ok(())
}

impl EngramStore {
    /// Register before reading a snapshot, so a racing commit cannot be missed.
    /// The callback must only signal a reader: no payload, store reads, or I/O.
    /// It runs after commit, outside store locks; panics are isolated from writes.
    pub fn subscribe_session_changes(
        &self,
        session: [u8; 16],
        signal: std::sync::Arc<dyn Fn() + Send + Sync>,
    ) -> SessionChangeSubscription {
        self.session_changes.subscribe(session, signal)
    }

    fn with_session_change<T>(
        &self,
        session: Option<[u8; 16]>,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, EngramStoreError> {
        let result = self.with_conn_fenced(f)?;
        self.session_changes.notify(session);
        Ok(result)
    }

    fn with_conn_fenced<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, EngramStoreError> {
        // The storage wrapper stringifies backend errors. Capture the typed
        // refusal before that boundary, while still returning the error through
        // the transaction so an unsuccessful mutation rolls back.
        let mut conflict = None;
        let inner = &self.inner;
        let result = inner.with_conn_fenced(|conn| {
            let result = (|| {
                if let Some(expected) = self.enrollment_generation {
                    let current: i64 = conn.query_row(
                        "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
                        [],
                        |row| row.get(0),
                    )?;
                    if current != expected {
                        return Err(store_conflict("enrollment_changed"));
                    }
                }
                f(conn)
            })();
            if let Err(error) = &result {
                conflict = find_conflict(error);
            }
            result
        });
        match (result, conflict) {
            (Err(_), Some(conflict)) => Err(EngramStoreError::Conflict(conflict)),
            (result, _) => result.map_err(Into::into),
        }
    }

    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, EngramStoreError> {
        Self::open_with_chain(descriptor, MIGRATIONS)
    }

    /// `open` with a prefix of the migration chain, so tests can inspect a
    /// store as an older binary left it.
    fn open_with_chain(
        descriptor: &StorageDescriptor,
        chain: &'static [Migration],
    ) -> Result<Self, EngramStoreError> {
        let inner = open_sqlite(descriptor)?;
        // Migration 36 removed the generic append journal. An unfinished old
        // operation must be recovered by its original binary before that journal
        // can be dropped; a later migration cannot rescue already-deleted bytes.
        let pending_legacy = inner.with_conn(|conn| {
            let exists = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='pending_control_appends')", [], |row| row.get::<_, bool>(0))?;
            if exists { conn.query_row("SELECT EXISTS(SELECT 1 FROM pending_control_appends)", [], |row| row.get::<_, bool>(0)) } else { Ok(false) }
        })?;
        if pending_legacy {
            return Err(EngramStoreError::PendingLegacyControlAppends);
        }
        let outcome = inner.migrate(NS, chain)?;
        // Migration 58 schedules the one-time wipe of the old backup plane;
        // it runs here, in one transaction with the removal of its marker.
        inner.with_conn_fenced(|conn| {
            let scheduled = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='backup_plane_wipe_pending')",
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .and_then(|exists| {
                    if !exists {
                        return Ok(false);
                    }
                    conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM backup_plane_wipe_pending)",
                        [],
                        |row| row.get::<_, bool>(0),
                    )
                })?;
            if scheduled {
                wipe_backup_plane_rows(conn)?;
            }
            Ok(())
        })?;
        // Schema 47 removes obsolete tables and columns, so older binaries
        // cannot safely query this store. A later schema can also introduce
        // serialized values this binary cannot decode.
        if outcome.store_ahead() {
            eprintln!(
                "engram store: store_ahead -- schema {} recorded, binary chain max {} \
                 (store ahead; compatibility is not guaranteed, schema 47 rollback floor)",
                outcome.recorded, outcome.chain_max
            );
        }
        Ok(Self {
            inner: std::sync::Arc::new(inner),
            enrollment_generation: None,
            session_changes: Default::default(),
        })
    }

    /// Bind background work to the current enrolment without holding a lock
    /// across network calls. Every mutation through this handle checks the
    /// captured generation inside its transaction, so a clear wins even when
    /// the work has not loaded its first lease row yet. Re-scoping preserves
    /// the original fence rather than adopting a later enrolment.
    pub fn enrollment_scope(&self) -> Result<Self, EngramStoreError> {
        let generation = match self.enrollment_generation {
            Some(generation) => generation,
            None => self.inner.with_conn(|conn| {
                conn.query_row(
                    "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
                    [],
                    |row| row.get(0),
                )
            })?,
        };
        Ok(Self {
            inner: std::sync::Arc::clone(&self.inner),
            enrollment_generation: Some(generation),
            session_changes: std::sync::Arc::clone(&self.session_changes),
        })
    }

    /// Highest schema version carried by this binary, derived from the migration
    /// chain rather than copied into deployment tooling.
    pub fn binary_schema_head() -> u64 {
        MIGRATIONS
            .last()
            .map(|migration| migration.version as u64)
            .unwrap_or(0)
    }

    /// Schema head recorded in the live managed store.
    pub fn schema_head(&self) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = ?1",
                    params![NS],
                    |row| row.get::<_, i64>(0),
                )
            })
            .map(|version| version as u64)
            .map_err(Into::into)
    }

    // ---- generations (§6 device chain, local ledger) --------------------

    /// Reserve the next signed generation identity and snapshot its parent in
    /// one writer-fenced transaction. Use the last reconciled cloud head, not an
    /// unpublished predecessor, so the signed parent is the same cloud head
    /// that publication expects to replace even during an outage.
    pub fn reserve_generation(&self) -> Result<GenerationReservation, EngramStoreError> {
        self.with_conn_fenced(|conn| {
                let parent_commit_hash = conn
                    .query_row(
                        "SELECT commit_hash FROM generations WHERE published=1 ORDER BY device_seq DESC LIMIT 1",
                        [],
                        |row| {
                            fixed_bytes::<32>(
                                row.get::<_, Vec<u8>>(0)?,
                                "generation commit_hash must be 32 bytes",
                            )
                        },
                    )
                    .optional()?;
                let reserved_through = conn.query_row(
                    "SELECT reserved_through FROM generation_seq_watermark WHERE id = 1",
                    [],
                    |row| row.get::<_, i64>(0),
                )?;
                let next = reserved_through.checked_add(1).ok_or_else(|| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                        "generation sequence exhausted",
                    )))
                })?;
                conn.execute(
                    "UPDATE generation_seq_watermark SET reserved_through = ?1 WHERE id = 1",
                    params![next],
                )?;
                Ok(GenerationReservation {
                    device_seq: next as u64,
                    parent_commit_hash,
                })
            })
    }

    /// Insert a completed generation with its skips and its sealed manifest's
    /// reference accounting. The accounting rides the same INSERT as the row
    /// itself: a generation and the evidence describing its budget occupancy
    /// commit together, so no crash window can leave a row whose accounting
    /// silently reads as never-measured when it was.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_full(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
        capture_skips: &[GenerationCaptureSkip],
        closure_accounting: Option<&GenerationClosureAccounting>,
    ) -> Result<u64, EngramStoreError> {
        let device_seq = reservation.device_seq;
        let capture_skips_json = serde_json::to_vec(capture_skips).map_err(|error| {
            EngramStoreError::InvalidData(format!("serializing capture skips: {error}"))
        })?;
        let closure_entries_json = closure_accounting
            .map(|accounting| serde_json::to_vec(&accounting.entry_objects))
            .transpose()
            .map_err(|error| {
                EngramStoreError::InvalidData(format!("serializing entry references: {error}"))
            })?;
        let generation_closure_objects = closure_accounting
            .map(|accounting| sql_u64(accounting.objects))
            .transpose()?;
        let reused_objects = closure_accounting
            .map(|accounting| sql_u64(accounting.reused_objects))
            .transpose()?;
        let entry_new_json = closure_accounting
            .and_then(|accounting| accounting.entry_new.as_ref())
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| {
                EngramStoreError::InvalidData(format!(
                    "serializing entry fresh accounting: {error}"
                ))
            })?;
        let new_objects = closure_accounting
            .and_then(|accounting| {
                accounting.new_objects.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_objects).sum::<u64>())
                })
            })
            .map(sql_u64)
            .transpose()?;
        let new_bytes = closure_accounting
            .and_then(|accounting| {
                accounting.new_bytes.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_bytes).sum::<u64>())
                })
            })
            .map(sql_u64)
            .transpose()?;
        self.with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO generations
                   (device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                    entry_count, staged_bytes, published, created_at, capture_skips_json,
                     generation_closure_objects, generation_closure_entries_json, reused_objects,
                     new_objects, new_bytes, generation_entry_new_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, unixepoch(), ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        sql_u64(device_seq)?,
                        pub_id,
                        commit_hash,
                        manifest_object_id,
                        i64::from(key_epoch),
                        chunk_policy.as_str(),
                        sql_u64(entry_count)?,
                        sql_u64(staged_bytes)?,
                        capture_skips_json,
                        generation_closure_objects,
                        closure_entries_json,
                        reused_objects,
                        new_objects,
                        new_bytes,
                        entry_new_json,
                    ],
                )?;
                conn.execute("UPDATE generation_seq_watermark SET captured_through=MAX(captured_through,?1) WHERE id=1", params![sql_u64(device_seq)?])?;
                Ok(device_seq)
            })
    }

    /// One generation by seq (latest when None).
    pub fn generation(&self, seq: Option<u64>) -> Result<Option<GenerationRow>, EngramStoreError> {
        self.query_generation(seq, false)
    }

    /// Select an unpublished generation by sequence, or the newest one when
    /// no sequence is supplied.
    pub fn unpublished_generation(
        &self,
        seq: Option<u64>,
    ) -> Result<Option<GenerationRow>, EngramStoreError> {
        self.query_generation(seq, true)
    }

    /// How many staged generations still await publication (scheduler
    /// backpressure input).
    pub fn unpublished_count(&self) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM generations WHERE published = 0",
                    [],
                    |r| r.get::<_, i64>(0),
                )
            })
            .map(|n| n as u64)
            .map_err(Into::into)
    }

    fn query_generation(
        &self,
        seq: Option<u64>,
        unpublished_only: bool,
    ) -> Result<Option<GenerationRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            // An optional-parameter OR would scan backwards through the ledger
            // for point lookups. Keep both variants sargable on device_seq.
            let comparison = if seq.is_some() { "=" } else { "<=" };
            let publication_filter = if unpublished_only { " AND published=0" } else { "" };
            let sql = format!("SELECT {GENERATION_COLUMNS} FROM generations WHERE device_seq {comparison} ?1{publication_filter} ORDER BY device_seq DESC LIMIT 1");
            let bound = seq.map(sql_u64).transpose()?.unwrap_or(i64::MAX);
            conn.query_row(&sql, params![bound], decode_generation).optional()
        }).map_err(Into::into)
    }

    /// The newest locally published cloud head before a new generation.
    pub fn publication_head_before(
        &self,
        device_seq: u64,
    ) -> Result<Option<PublicationHead>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT device_seq,manifest_object_id,commit_hash,key_epoch,?2 FROM generations WHERE published=1 AND device_seq < ?1 ORDER BY device_seq DESC LIMIT 1",
                    params![i64::try_from(device_seq).unwrap_or(i64::MAX), GENERATION_ENCODING_ID],
                    |row| {
                        Ok(PublicationHead {
                            device_seq: row.get::<_, i64>(0)? as u64,
                            object_id: fixed_bytes::<16>(
                                row.get::<_, Vec<u8>>(1)?,
                                "publication head object_id must be 16 bytes",
                            )?,
                            commit_hash: fixed_bytes::<32>(
                                row.get::<_, Vec<u8>>(2)?,
                                "publication head commit_hash must be 32 bytes",
                            )?,
                            key_epoch: row.get(3)?,
                            encoding_id: row.get(4)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn generation_stats(&self) -> Result<GenerationStats, EngramStoreError> {
        self.inner.with_conn(|conn| {
            conn.query_row("SELECT
                COALESCE((SELECT staged FROM generation_status_counts WHERE singleton=1),0),
                COALESCE((SELECT unpublished FROM generation_status_counts WHERE singleton=1),0),
                (SELECT device_seq FROM generations WHERE published=1 ORDER BY device_seq DESC LIMIT 1),
                (SELECT published_at FROM generations WHERE published=1 ORDER BY published_at DESC LIMIT 1)", [], |r| Ok(GenerationStats {
                staged:r.get(0)?, staged_unpublished:r.get(1)?, last_published:r.get(2)?, last_publish_unix:r.get(3)?,
            }))
        }).map_err(Into::into)
    }

    /// pub_ids of PUBLISHED generations strictly older than the given
    /// device_seq — the staged-dir retention sweep's input (staged
    /// objects are deletable once the cloud holds them; the newest
    /// published generation's staging stays as a warm restore cache).
    pub fn published_pub_ids_before(
        &self,
        device_seq: u64,
    ) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        let rows = self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT pub_id FROM generations WHERE published = 1 AND device_seq < ?1",
            )?;
            let ids = stmt
                .query_map(params![sql_u64(device_seq)?], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ids)
        })?;
        rows.into_iter()
            .map(|v| fixed_bytes::<16>(v, "publication id must be 16 bytes").map_err(Into::into))
            .collect()
    }

    /// This device's §12.4 journal-chain cursor: (next_seq,
    /// prev_record_object_id). Zeros before the first record.
    pub fn journal_cursor(&self) -> Result<(u64, [u8; 16]), EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT next_seq, prev_object_id FROM journal_chain WHERE id = 1",
                [],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
        })?;
        Ok(row
            .map(|(seq, prev)| {
                Ok::<_, rusqlite::Error>((
                    seq,
                    fixed_bytes::<16>(prev, "journal cursor must be 16 bytes")?,
                ))
            })
            .transpose()?
            .unwrap_or((0, [0; 16])))
    }

    /// Commit the local recovery boundary for one cloud publication.
    ///
    /// A published generation is no longer selected for retry, so its published
    /// flag, upload accounting, and advanced journal cursor must become durable
    /// together. Leaving the cursor behind would make the next publication reuse
    /// an intent sequence that is already bound to the completed generation.
    pub fn complete_publication(
        &self,
        device_seq: u64,
        uploaded_bytes: u64,
        uploaded_objects: u64,
        next_journal_seq: u64,
        previous_journal_object_id: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.complete_publication_with_page_db_deaths(
            device_seq,
            uploaded_bytes,
            uploaded_objects,
            next_journal_seq,
            previous_journal_object_id,
            None,
        )
    }

    /// Read the first observation of still-dead slots, keyed by slab for one entry.
    pub fn page_db_death_times(
        &self,
        entry_id: &str,
    ) -> Result<std::collections::BTreeMap<[u8; 16], u64>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT slab_object_id, dead_since_ms FROM page_db_slab_deaths WHERE entry_id = ?1 ORDER BY slab_object_id"
            )?;
            let times = statement.query_map([entry_id], |row| {
                Ok((fixed_bytes::<16>(row.get(0)?, "slab object id must be 16 bytes")?, row.get(1)?))
            })?.collect();
            times
        }).map_err(Into::into)
    }

    /// Advance the published head and its dead-slot observations atomically.
    /// Carried entries retain their observations; absent entries lose them.
    pub fn complete_publication_with_page_db_deaths(
        &self,
        device_seq: u64,
        uploaded_bytes: u64,
        uploaded_objects: u64,
        next_journal_seq: u64,
        previous_journal_object_id: [u8; 16],
        deaths: Option<&PageDbHeadDeaths>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE generations
                     SET published = 1, uploaded_bytes = ?2, uploaded_objects = ?3,
                         published_at = unixepoch()
                     WHERE device_seq = ?1 AND published = 0",
                params![
                    sql_u64(device_seq)?,
                    sql_u64(uploaded_bytes)?,
                    sql_u64(uploaded_objects)?
                ],
            )?;
            if changed != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            if let Some(deaths) = deaths {
                let mut statement = conn.prepare("SELECT DISTINCT entry_id FROM page_db_slab_deaths")?;
                let entries: Vec<String> = statement.query_map([], |row| row.get(0))?.collect::<Result<_, _>>()?;
                for entry in entries {
                    if !deaths.entries.contains(&entry) {
                        conn.execute("DELETE FROM page_db_slab_deaths WHERE entry_id = ?1", [&entry])?;
                    }
                }
                for capture in &deaths.captured {
                    let mut statement = conn.prepare("SELECT slab_object_id, dead_since_ms FROM page_db_slab_deaths WHERE entry_id = ?1")?;
                    let previous: std::collections::BTreeMap<[u8; 16], u64> = statement.query_map([&capture.entry_id], |row| {
                        Ok((fixed_bytes::<16>(row.get(0)?, "slab object id must be 16 bytes")?, row.get(1)?))
                    })?.collect::<Result<_, _>>()?;
                    conn.execute("DELETE FROM page_db_slab_deaths WHERE entry_id = ?1", [&capture.entry_id])?;
                    for slab in &capture.dead_slabs {
                        // Upgrades, restored stores and new machines have no
                        // history. Start at this capture, not the slab's birth,
                        // so missing observations never cause a mass repack.
                        let death = previous.get(slab).copied().unwrap_or(capture.capture_time_ms);
                        conn.execute("INSERT INTO page_db_slab_deaths (entry_id, slab_object_id, dead_since_ms) VALUES (?1, ?2, ?3)",
                            params![capture.entry_id, slab, sql_u64(death)?])?;
                    }
                }
            }
            conn.execute(
                "INSERT INTO journal_chain (id, next_seq, prev_object_id)
                     VALUES (1, ?1, ?2)
                     ON CONFLICT(id) DO UPDATE SET
                       next_seq = excluded.next_seq,
                       prev_object_id = excluded.prev_object_id",
                params![sql_u64(next_journal_seq)?, previous_journal_object_id],
            )?;
            clear_publication_rows(conn, device_seq)?;
            conn.execute("DELETE FROM publication_replan_exclusions", [])?;
            // Publication completes the cloud half of an already-staged
            // capture. Clear its failure circuit in this same transaction so
            // a recovered backlog cannot remain published yet capture-gated.
            // Preserve the prior attempt outcome and timestamp: publication
            // is recovery, not a capture attempt.
            conn.execute(
                "UPDATE capture_attempt_latch SET
                         consecutive_failures = 0,
                         streak_started_at = NULL,
                         measured_attempts = 0,
                         streak_bytes_read = NULL,
                         streak_bytes_written = NULL,
                         attempt_environment = NULL,
                         recovered_at = unixepoch(),
                         recovery_reason = 'staged_generation_published'
                       WHERE id = 1 AND consecutive_failures > 0",
                [],
            )?;
            Ok(())
        })
    }

    /// Every retired commit hash this device can recognize during cloud-head
    /// readback. The full row remains in the store; the transport needs only the
    /// classifier key.
    pub fn retired_generation_commit_hashes(&self) -> Result<Vec<[u8; 32]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT commit_hash FROM generation_retirement_tombstones ORDER BY device_seq",
                )?;
                let hashes = statement
                    .query_map([], |row| {
                        fixed_bytes::<32>(
                            row.get::<_, Vec<u8>>(0)?,
                            "retired generation commit_hash must be 32 bytes",
                        )
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(hashes)
            })
            .map_err(Into::into)
    }

    pub fn generation_retirement_tombstone(
        &self,
        commit_hash: [u8; 32],
    ) -> Result<Option<GenerationRetirementTombstone>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            conn.query_row("SELECT device_seq,pub_id,commit_hash,retired_at,cause FROM generation_retirement_tombstones WHERE commit_hash=?1", params![commit_hash], |r| Ok(GenerationRetirementTombstone {
                device_seq:r.get(0)?, pub_id:fixed_bytes(r.get(1)?, "retired pub_id")?,
                commit_hash:fixed_bytes(r.get(2)?, "retired commit_hash")?, retired_at:r.get(3)?, cause:r.get(4)?,
            })).optional()
        }).map_err(Into::into)
    }

    /// Record independently attested history that predates the tombstone
    /// schema. This does not update `generation_seq_watermark`: a retired
    /// identity is evidence of prior allocation, never a new allocation.
    pub fn backfill_generation_retirement(
        &self,
        device_seq: u64,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        cause: &str,
    ) -> Result<(), EngramStoreError> {
        if cause.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "retirement cause must not be empty".into(),
            ));
        }
        self.with_conn_fenced(|conn| {
            let reserved_through = conn.query_row(
                "SELECT reserved_through FROM generation_seq_watermark WHERE id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )?;
            if device_seq == 0 || device_seq > reserved_through as u64 {
                return Err(store_conflict("retirement identity was not reserved"));
            }
            if conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM generations WHERE device_seq = ?1)",
                params![sql_u64(device_seq)?],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(store_conflict("retirement identity still has a generation"));
            }
            let changed = conn.execute(
                "INSERT INTO generation_retirement_tombstones
                 (device_seq, pub_id, commit_hash, retired_at, cause)
                 VALUES (?1, ?2, ?3, unixepoch(), ?4)
                 ON CONFLICT(device_seq) DO UPDATE SET
                   pub_id = excluded.pub_id,
                   commit_hash = excluded.commit_hash,
                   cause = excluded.cause
                 WHERE pub_id = excluded.pub_id AND commit_hash = excluded.commit_hash",
                params![sql_u64(device_seq)?, pub_id, commit_hash, cause],
            )?;
            if changed != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Unix seconds of the most recent recorded generation (0 = never)
    /// — the scheduler's last-full-capture input.
    pub fn latest_capture_unix(&self) -> Result<u64, EngramStoreError> {
        let v = self.inner.with_conn(|conn| {
            Ok(conn
                .query_row("SELECT MAX(created_at) FROM generations", [], |r| {
                    r.get::<_, Option<i64>>(0)
                })?
                .unwrap_or(0) as u64)
        })?;
        Ok(v)
    }

    /// Record one terminal capture outcome and its already-observed logical I/O.
    ///
    /// Failure totals and cadence are streak-scoped. Success clears them because
    /// a lifetime accumulator would be a deadline rather than a bound on repeated
    /// work. `attempt_environment` is written only for failures; it is the event
    /// witness the automatic scheduler uses to admit a recovery probe after the
    /// ceiling without falling back to timer-based retries forever.
    ///
    /// [`NOTHING_TO_CAPTURE_CODE`] is neither a failure nor a success: the row
    /// takes its outcome and time, and the streak, its start and its totals stay
    /// as they were. A machine with no module catalog therefore never builds a
    /// streak, and an idle tick between real failures does not hide them.
    ///
    /// `caller` is recorded for every outcome, success included: it is metadata
    /// on the record, never a condition on making one. It comes from the entry
    /// point that began the attempt, so this function neither infers it nor
    /// defaults it.
    pub fn record_capture_attempt_with_cost(
        &self,
        outcome_code: Option<&str>,
        detail: Option<&str>,
        cost: Option<CaptureAttemptCost>,
        attempt_environment: Option<[u8; 32]>,
        caller: CaptureCaller,
    ) -> Result<(), EngramStoreError> {
        let now = unix_now().max(0);
        let as_sql = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        self.with_conn_fenced(|conn| {
            let previous = conn
                .query_row(
                    "SELECT consecutive_failures, attempted_at, streak_started_at,
                            measured_attempts, streak_bytes_read, streak_bytes_written, phase
                       FROM capture_attempt_latch WHERE id = 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<i64>>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<i64>>(4)?,
                            row.get::<_, Option<i64>>(5)?,
                            row.get::<_, Option<String>>(6)?,
                        ))
                    },
                )
                .optional()?;
            let (
                previous_streak,
                previous_attempted_at,
                previous_started_at,
                previous_measured,
                previous_bytes_read,
                previous_bytes_written,
                previous_phase,
            ) = previous.unwrap_or((0, now, None, 0, None, None, None));

            // This outcome follows a successfully captured, durably staged
            // generation. A storage outage delays publication but is not a
            // failed capture, so it must not close the capture failure gate.
            let failed = outcome_code.is_some_and(|code| {
                code != TRANSIENT_PUBLISH_UPLOAD_CODE
                    && code != BACKUP_WIPE_DRAINING_PUBLISH_CODE
                    && code != BACKUP_WIPE_PENDING_PUBLISH_CODE
            });
            // An idle attempt found nothing to capture. It is not a failure, so
            // it adds no strike; it is not a success either, so it does not
            // clear the strikes real failures already earned. The streak and
            // its accumulated cost pass through it unchanged, and only the
            // outcome, detail and time move. A stale dedup plan is recorded
            // the same way (see `STALE_DEDUP_PLAN_CODE`).
            let idle = outcome_code == Some(NOTHING_TO_CAPTURE_CODE)
                || outcome_code == Some(STALE_DEDUP_PLAN_CODE);
            let failed = failed && !idle;
            let carry_streak = idle && previous_streak > 0;
            let streak = if failed {
                previous_streak.max(0).saturating_add(1)
            } else if carry_streak {
                previous_streak
            } else {
                0
            };
            let streak_started_at = (failed || carry_streak).then(|| {
                if previous_streak > 0 {
                    previous_started_at.unwrap_or(previous_attempted_at.max(0))
                } else {
                    now
                }
            });
            let measured_attempts = if failed {
                previous_measured
                    .max(0)
                    .saturating_add(i64::from(cost.is_some()))
            } else if carry_streak {
                previous_measured.max(0)
            } else {
                0
            };
            let streak_bytes_read = if failed {
                match cost {
                    Some(cost) => Some(
                        previous_bytes_read
                            .unwrap_or(0)
                            .max(0)
                            .saturating_add(as_sql(cost.bytes_read)),
                    ),
                    None => previous_bytes_read,
                }
            } else if carry_streak {
                previous_bytes_read
            } else {
                None
            };
            let streak_bytes_written = if failed {
                match cost {
                    Some(cost) => Some(
                        previous_bytes_written
                            .unwrap_or(0)
                            .max(0)
                            .saturating_add(as_sql(cost.bytes_written)),
                    ),
                    None => previous_bytes_written,
                }
            } else if carry_streak {
                previous_bytes_written
            } else {
                None
            };
            let last_bytes_read = cost.map(|cost| as_sql(cost.bytes_read));
            let last_bytes_written = cost.map(|cost| as_sql(cost.bytes_written));
            let environment = failed
                .then_some(attempt_environment)
                .flatten()
                .map(|digest| digest.to_vec());
            let failure_phase = failed.then_some(previous_phase).flatten();

            conn.execute(
                "INSERT INTO capture_attempt_latch
                     (id, outcome_code, detail, attempted_at, consecutive_failures, phase, phase_at,
                      streak_started_at, measured_attempts, streak_bytes_read,
                      streak_bytes_written, last_bytes_read, last_bytes_written,
                      attempt_environment, failure_phase, recovered_at, recovery_reason,
                      caller)
                 VALUES (1, ?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6, ?7, ?8, ?9, ?10,
                         ?11, ?12, NULL, NULL, ?13)
                 ON CONFLICT(id) DO UPDATE SET
                     outcome_code = excluded.outcome_code,
                     detail = excluded.detail,
                     attempted_at = excluded.attempted_at,
                     consecutive_failures = excluded.consecutive_failures,
                     phase = NULL,
                     phase_at = NULL,
                     streak_started_at = excluded.streak_started_at,
                     measured_attempts = excluded.measured_attempts,
                     streak_bytes_read = excluded.streak_bytes_read,
                     streak_bytes_written = excluded.streak_bytes_written,
                     last_bytes_read = excluded.last_bytes_read,
                     last_bytes_written = excluded.last_bytes_written,
                     attempt_environment = excluded.attempt_environment,
                     failure_phase = excluded.failure_phase,
                     recovered_at = NULL,
                     recovery_reason = NULL,
                     caller = excluded.caller",
                params![
                    outcome_code,
                    detail,
                    now,
                    streak,
                    streak_started_at,
                    measured_attempts,
                    streak_bytes_read,
                    streak_bytes_written,
                    last_bytes_read,
                    last_bytes_written,
                    environment,
                    failure_phase,
                    caller.as_str(),
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Record the phase of a running capture in the same row as its last outcome.
    /// Do not change the consecutive-failure count or caller during a phase
    /// update: those fields still describe the previous completed attempt.
    /// The running capture's caller is recorded with its outcome. When no row
    /// exists, create one with outcome `running`, not a successful completion.
    pub fn record_capture_phase(&self, phase: &str) -> Result<(), EngramStoreError> {
        // An observed phase is positive progress, not a terminal success outcome.
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO capture_attempt_latch
                     (id, outcome_code, detail, attempted_at, consecutive_failures, phase, phase_at)
                 VALUES (1, 'running', NULL, unixepoch(), 0, ?1, unixepoch())
                 ON CONFLICT(id) DO UPDATE SET
                     phase = excluded.phase,
                     phase_at = excluded.phase_at",
                params![phase],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The latest capture attempt, or `None` when none has been recorded since
    /// the migration. Absence is a real state -- it means the loop has not
    /// reached the funnel since this store gained the table -- and is reported
    /// rather than defaulted.
    pub fn capture_attempt(&self) -> Result<Option<CaptureAttemptRow>, EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT outcome_code, detail, attempted_at, consecutive_failures,
                        streak_started_at, measured_attempts, streak_bytes_read,
                        streak_bytes_written, last_bytes_read, last_bytes_written,
                        attempt_environment, failure_phase, recovered_at, recovery_reason,
                        phase, phase_at, caller
                   FROM capture_attempt_latch WHERE id = 1",
                [],
                |row| {
                    let environment = row
                        .get::<_, Option<Vec<u8>>>(10)?
                        .map(|bytes| fixed_bytes::<32>(bytes, "capture attempt environment"))
                        .transpose()?;
                    // A stored caller this binary does not know reads as Unknown
                    // rather than as the nearest value it does know: the point of
                    // the column is attribution, and a wrong attribution is worse
                    // than a missing one.
                    let caller = row
                        .get::<_, Option<String>>(16)?
                        .as_deref()
                        .and_then(CaptureCaller::parse)
                        .unwrap_or(CaptureCaller::Unknown);
                    Ok(CaptureAttemptRow {
                        outcome_code: row.get::<_, Option<String>>(0)?,
                        detail: row.get::<_, Option<String>>(1)?,
                        attempted_at: row.get::<_, i64>(2)?.max(0) as u64,
                        consecutive_failures: row.get::<_, i64>(3)?.max(0) as u64,
                        streak_started_at: row.get::<_, Option<i64>>(4)?.map(|at| at.max(0) as u64),
                        measured_attempts: row.get::<_, i64>(5)?.max(0) as u64,
                        streak_bytes_read: row
                            .get::<_, Option<i64>>(6)?
                            .map(|bytes| bytes.max(0) as u64),
                        streak_bytes_written: row
                            .get::<_, Option<i64>>(7)?
                            .map(|bytes| bytes.max(0) as u64),
                        last_bytes_read: row
                            .get::<_, Option<i64>>(8)?
                            .map(|bytes| bytes.max(0) as u64),
                        last_bytes_written: row
                            .get::<_, Option<i64>>(9)?
                            .map(|bytes| bytes.max(0) as u64),
                        attempt_environment: environment,
                        failure_phase: row.get::<_, Option<String>>(11)?,
                        recovered_at: row.get::<_, Option<i64>>(12)?.map(|at| at.max(0) as u64),
                        recovery_reason: row.get::<_, Option<String>>(13)?,
                        caller,
                        phase: row.get::<_, Option<String>>(14)?,
                        phase_at: row.get::<_, Option<i64>>(15)?.map(|at| at.max(0) as u64),
                    })
                },
            )
            .optional()
        })?;
        Ok(row)
    }

    /// Append one scheduled restorability check and prune the history to its
    /// most recent rows.
    pub fn record_scheduled_verify(
        &self,
        row: &ScheduledVerifyRow,
    ) -> Result<(), EngramStoreError> {
        let as_sql = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO scheduled_verify_runs
                     (attempted_at, outcome, generation, source, scope, objects_checked,
                       failure_count, failures_json, skip_reason, encodings_json)
                  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    as_sql(row.attempted_at),
                    row.outcome.as_str(),
                    row.generation.map(as_sql),
                    row.source,
                    row.scope,
                    row.objects_checked.map(as_sql),
                    as_sql(row.failure_count),
                    row.failures_json,
                    row.skip_reason,
                    row.encodings_json,
                ],
            )?;
            // The newest check that actually ran is always kept, however many
            // skipped retries followed it: it is the one status reports as the
            // last real verdict.
            conn.execute(
                "DELETE FROM scheduled_verify_runs
                  WHERE id <= (SELECT id FROM scheduled_verify_runs
                                ORDER BY id DESC LIMIT 1 OFFSET ?1)
                    AND id IS NOT (SELECT MAX(id) FROM scheduled_verify_runs
                                    WHERE outcome <> 'skipped')",
                params![SCHEDULED_VERIFY_HISTORY],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The newest scheduled restorability check, of any outcome.
    pub fn last_scheduled_verify(&self) -> Result<Option<ScheduledVerifyRow>, EngramStoreError> {
        self.scheduled_verify_where("1 = 1")
    }

    /// The newest scheduled restorability check that actually ran (any outcome
    /// but skipped). The scheduler measures its interval from this row, so a
    /// skipped attempt is retried instead of postponing the next check.
    pub fn last_run_scheduled_verify(
        &self,
    ) -> Result<Option<ScheduledVerifyRow>, EngramStoreError> {
        self.scheduled_verify_where("outcome <> 'skipped'")
    }

    fn scheduled_verify_where(
        &self,
        predicate: &'static str,
    ) -> Result<Option<ScheduledVerifyRow>, EngramStoreError> {
        let sql = format!(
            "SELECT attempted_at, outcome, generation, source, scope, objects_checked,
                    failure_count, failures_json, skip_reason, encodings_json
               FROM scheduled_verify_runs WHERE {predicate} ORDER BY id DESC LIMIT 1"
        );
        let row = self.inner.with_conn(|conn| {
            conn.query_row(&sql, [], |row| {
                Ok(ScheduledVerifyRow {
                    attempted_at: row.get::<_, i64>(0)?.max(0) as u64,
                    outcome: ScheduledVerifyOutcome::parse(&row.get::<_, String>(1)?),
                    generation: row
                        .get::<_, Option<i64>>(2)?
                        .map(|value| value.max(0) as u64),
                    source: row.get(3)?,
                    scope: row.get(4)?,
                    objects_checked: row
                        .get::<_, Option<i64>>(5)?
                        .map(|value| value.max(0) as u64),
                    failure_count: row.get::<_, i64>(6)?.max(0) as u64,
                    failures_json: row.get(7)?,
                    skip_reason: row.get(8)?,
                    encodings_json: row.get(9)?,
                })
            })
            .optional()
        })?;
        Ok(row)
    }

    /// Record one capture that met rejected module descriptors: count it,
    /// stamp the time, and replace the module list with `modules`. The
    /// rejection is positioned at the newest generation captured so far; the
    /// capture then moves it to the generation it produces with
    /// [`Self::mark_descriptor_rejection_generation`].
    pub fn record_descriptor_rejection(
        &self,
        modules: &[(String, String)],
    ) -> Result<(), EngramStoreError> {
        if modules.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "descriptor rejection must name at least one module".into(),
            ));
        }
        self.with_conn_fenced(|conn| {
            let rejected_generation = conn.query_row(
                "SELECT NULLIF(captured_through,0) FROM generation_seq_watermark WHERE id=1",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )?;
            conn.execute(
                "INSERT INTO descriptor_rejection_latch
                     (id, rejection_count, last_rejected_at, rejected_generation)
                 VALUES (1, 1, unixepoch(), ?1)
                 ON CONFLICT(id) DO UPDATE SET
                     rejection_count = descriptor_rejection_latch.rejection_count + 1,
                     last_rejected_at = excluded.last_rejected_at,
                     rejected_generation = excluded.rejected_generation",
                params![rejected_generation],
            )?;
            conn.execute("DELETE FROM descriptor_rejection_modules", [])?;
            let mut insert = conn.prepare(
                "INSERT INTO descriptor_rejection_modules(module_id,reason) VALUES (?1,?2)",
            )?;
            for (module_id, reason) in modules {
                insert.execute(params![module_id, reason])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Position the latest rejection at `generation`, the generation that was
    /// just captured with rejected modules carried forward. Without this the
    /// new generation would read as a clean capture made after the rejection.
    pub fn mark_descriptor_rejection_generation(
        &self,
        generation: u64,
    ) -> Result<(), EngramStoreError> {
        let updated = self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE descriptor_rejection_latch
                 SET rejected_generation = MAX(COALESCE(rejected_generation, 0), ?1)
                 WHERE id = 1",
                params![sql_u64(generation)?],
            )
        })?;
        if updated != 1 {
            return Err(EngramStoreError::InvalidData(
                "no descriptor rejection is recorded to position".into(),
            ));
        }
        Ok(())
    }

    /// The durable rejection latch plus the newest completed generation. Keeping
    /// both positions in this result lets callers render active vs resolved
    /// without consulting a separate status surface.
    pub fn descriptor_rejection_status(
        &self,
    ) -> Result<Option<DescriptorRejectionStatus>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let latch = conn
                    .query_row(
                        "SELECT rejection_count, last_rejected_at, rejected_generation
                         FROM descriptor_rejection_latch WHERE id = 1",
                        [],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)? as u64,
                                row.get::<_, i64>(1)?,
                                row.get::<_, Option<i64>>(2)?.map(|value| value as u64),
                            ))
                        },
                    )
                    .optional()?;
                let Some((count, last_rejected_at, rejected_generation)) = latch else {
                    return Ok(None);
                };
                let newest_generation = conn.query_row(
                    "SELECT NULLIF(captured_through,0) FROM generation_seq_watermark WHERE id=1",
                    [],
                    |row| {
                        row.get::<_, Option<i64>>(0)
                            .map(|value| value.map(|value| value as u64))
                    },
                )?;
                let mut statement = conn.prepare(
                    "SELECT module_id, reason FROM descriptor_rejection_modules ORDER BY module_id",
                )?;
                let modules = statement
                    .query_map([], |row| {
                        Ok(DescriptorRejectionModule {
                            module_id: row.get(0)?,
                            reason: row.get(1)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Some(DescriptorRejectionStatus {
                    count,
                    last_rejected_at,
                    rejected_generation,
                    newest_generation,
                    modules,
                }))
            })
            .map_err(Into::into)
    }

    /// The newest PUBLISHED generation (highest device_seq with published=1),
    /// or None when no generation has ever reached the cloud. This is the
    /// post-publish "current head" the staleness predicate compares every
    /// staged-unpublished generation's planned `expected_head` against.
    pub fn newest_published_generation(&self) -> Result<Option<GenerationRow>, EngramStoreError> {
        let seq = self.inner.with_conn(|conn| {
            let seq = conn.query_row(
                "SELECT MAX(device_seq) FROM generations WHERE published = 1",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )?;
            Ok(seq.map(|value| value as u64))
        })?;
        match seq {
            Some(seq) => self.generation(Some(seq)),
            None => Ok(None),
        }
    }

    /// The newest locally published cloud head.
    pub fn newest_publication_head(&self) -> Result<Option<PublicationHead>, EngramStoreError> {
        self.publication_head_before(u64::MAX)
    }

    /// Decode only the requested newest rows; the maintained summary preserves
    /// aggregate facts without scanning or decoding the retained history.
    pub fn published_history(
        &self,
        recent_rows: usize,
    ) -> Result<PublishedHistory, EngramStoreError> {
        let limit = i64::try_from(recent_rows).unwrap_or(i64::MAX);
        self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT {GENERATION_COLUMNS} FROM generations WHERE published=1 ORDER BY device_seq DESC LIMIT ?1"))?;
            let mut recent = stmt.query_map(params![limit], decode_generation)?.collect::<Result<Vec<_>, _>>()?;
            recent.reverse();
            let (sample_count, invalid) = conn.query_row("SELECT sample_count, invalid_intervals != 0 FROM published_history_summary WHERE singleton=1", [], |r| Ok((r.get::<_, usize>(0)?, r.get::<_, bool>(1)?))).optional()?.unwrap_or((0, false));
            Ok(PublishedHistory { recent, sample_count, intervals_valid: !invalid })
        }).map_err(Into::into)
    }

    /// Return publication IDs whose staging directories are still reachable
    /// from the ledger. Boot cleanup uses this membership evidence without
    /// decoding optional accounting fields or serialized generation metadata.
    pub fn generation_pub_ids(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare("SELECT pub_id FROM generations")?;
                let ids = stmt
                    .query_map([], |r| {
                        fixed_bytes::<16>(r.get(0)?, "generation publication id must be 16 bytes")
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(ids)
            })
            .map_err(Into::into)
    }

    /// Staged generations in ascending sequence order for boot and publish sweeps.
    pub fn list_unpublished_generations(&self) -> Result<Vec<GenerationRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT {GENERATION_COLUMNS} FROM generations WHERE published=0 ORDER BY device_seq"))?;
            let rows = stmt.query_map([], decode_generation)?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }).map_err(Into::into)
    }

    /// Retire a staged-unpublished generation: DELETE the generations row
    /// plus every store-level dependent keyed to it. Dependents cleaned:
    ///
    /// - publication attempts, reservations, and claim batches, including a
    ///   rotated attempt's publication identity;
    /// - terminal restore-unit runs. Live runs retain their command identity
    ///   and outcomes so retries cannot start a second owner operation.
    ///
    /// The on-disk staging dir is removed by the caller (it holds ~1.1 GB
    /// of sealed chunks per generation). `generation_seq_watermark` remains
    /// above retired rows, so a future signed capture reserves a fresh sequence.
    pub fn delete_generation(&self, device_seq: u64, cause: &str) -> Result<(), EngramStoreError> {
        if cause.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "retirement cause must not be empty".into(),
            ));
        }
        self.with_conn_fenced(|conn| {
            let generation = conn
                .query_row(
                    "SELECT pub_id, commit_hash, published FROM generations WHERE device_seq = ?1",
                    params![sql_u64(device_seq)?],
                    |row| {
                        Ok((
                            fixed_bytes::<16>(
                                row.get::<_, Vec<u8>>(0)?,
                                "generation pub_id must be 16 bytes",
                            )?,
                            fixed_bytes::<32>(
                                row.get::<_, Vec<u8>>(1)?,
                                "generation commit_hash must be 32 bytes",
                            )?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((pub_id, commit_hash, published)) = generation else {
                return Ok(());
            };
            if published {
                return Err(store_conflict("published generation cannot be retired"));
            }
            clear_publication_rows(conn, device_seq)?;
            // The tombstone and DELETE share this fenced transaction. Any error
            // after the insert rolls both back rather than leaving an identity
            // gap that a cloud readback could misclassify as foreign.
            conn.execute(
                "INSERT INTO generation_retirement_tombstones
                 (device_seq, pub_id, commit_hash, retired_at, cause)
                 VALUES (?1, ?2, ?3, unixepoch(), ?4)",
                params![sql_u64(device_seq)?, pub_id, commit_hash, cause],
            )?;

            conn.execute(
                "DELETE FROM restore_unit_runs WHERE generation = ?1 AND state = 'completed'",
                params![sql_u64(device_seq)?],
            )?;
            let changed = conn.execute(
                "DELETE FROM generations WHERE device_seq = ?1",
                params![sql_u64(device_seq)?],
            )?;
            if changed != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Ok(())
        })?;
        Ok(())
    }

    // ---- dedup map (§5.3) ----------------------------------------------

    /// Replace the chunked dedup map atomically.
    ///
    /// `chunks` are the sealed pieces in order; `body_digest` is BLAKE3 over the
    /// concatenated PLAINTEXT the caller sealed. Both the chunks and the
    /// completeness manifest are written in one transaction, so a crash leaves
    /// either the previous map or none -- never a set whose count disagrees with
    /// its manifest.
    pub fn put_dedup_map_chunks(
        &self,
        object_id: [u8; 16],
        chunks: &[Vec<u8>],
        body_digest: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        if chunks.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "a dedup map must have at least one chunk".into(),
            ));
        }
        let count = i64::try_from(chunks.len()).map_err(|_| {
            EngramStoreError::InvalidData("dedup map chunk count exceeds SQLite range".into())
        })?;
        self.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM dedup_map_chunks", [])?;
            let mut insert =
                conn.prepare("INSERT INTO dedup_map_chunks (seq, chunk_blob) VALUES (?1, ?2)")?;
            for (seq, chunk) in chunks.iter().enumerate() {
                insert.execute(params![sql_u64(seq)?, chunk])?;
            }
            conn.execute(
                "INSERT INTO dedup_map_meta (id, object_id, chunk_count, body_digest, updated_at)
                 VALUES (1, ?1, ?2, ?3, unixepoch())
                 ON CONFLICT(id) DO UPDATE SET
                     object_id = excluded.object_id,
                     chunk_count = excluded.chunk_count,
                     body_digest = excluded.body_digest,
                     updated_at = excluded.updated_at",
                params![object_id.as_slice(), count, body_digest.as_slice()],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The chunked dedup map, or `None` when it is absent OR INCOMPLETE.
    ///
    /// A partial set reads as absent by design. A torn map that looks valid is
    /// worse than no map: the capture would trust it and re-upload everything it
    /// wrongly believes is new, which is the failure that walled this account at
    /// its quota. The caller still verifies the plaintext digest after opening
    /// the seal; this checks what can be checked without the key.
    pub fn get_dedup_map_chunks(&self) -> Result<Option<StoredDedupMap>, EngramStoreError> {
        let assembled = self.inner.with_conn(|conn| {
            let meta = conn
                .query_row(
                    "SELECT object_id, chunk_count, body_digest FROM dedup_map_meta WHERE id = 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((object_id, chunk_count, body_digest)) = meta else {
                return Ok(None);
            };
            let mut statement =
                conn.prepare("SELECT seq, chunk_blob FROM dedup_map_chunks ORDER BY seq")?;
            let mut chunks = Vec::new();
            let mut expected_seq = 0i64;
            let mut gap = false;
            for row in statement.query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })? {
                let (seq, blob) = row?;
                // A GAP is torn, not merely short: seq 0,1,3 has three rows and
                // is missing one, which a count check alone would not catch.
                if seq != expected_seq {
                    gap = true;
                }
                expected_seq = seq + 1;
                chunks.push(blob);
            }
            if gap || i64::try_from(chunks.len()).unwrap_or(i64::MAX) != chunk_count {
                return Ok(None);
            }
            Ok(Some((object_id, chunks, body_digest)))
        })?;
        let Some((object_id, chunks, body_digest)) = assembled else {
            return Ok(None);
        };
        let object_id: [u8; 16] = object_id.try_into().map_err(|_| {
            EngramStoreError::InvalidData("dedup map object id is not 16 bytes".into())
        })?;
        let body_digest: [u8; 32] = body_digest.try_into().map_err(|_| {
            EngramStoreError::InvalidData("dedup map body digest is not 32 bytes".into())
        })?;
        Ok(Some((object_id, chunks, body_digest)))
    }

    // ---- restore journal (§9) -------------------------------------------

    /// Record small progress rows, creating shared recovery metadata in the
    /// same transaction as the first state. Old runs retain their per-row
    /// format so recovery never mixes two sources of recovery authority.
    /// The encoder runs only when metadata actually needs to be written.
    pub fn record_restore_progress(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.record_restore_progress_detail(restore_id, entry_id, state, None, encode_detail)
    }

    /// Persist newly verified preparation evidence with the state it certifies.
    /// Shared recovery metadata stays write-once. Per-entry evidence lives in
    /// the progress row so preparing many entries does not rewrite a growing run.
    pub fn record_restore_preparation(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
        preparation: &[u8],
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.record_restore_progress_detail(
            restore_id,
            entry_id,
            state,
            Some(preparation),
            encode_detail,
        )
    }

    fn record_restore_progress_detail(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
        preparation: Option<&[u8]>,
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let shared: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM restore_run_details WHERE restore_id=?1)",
                params![restore_id],
                |row| row.get(0),
            )?;
            let mut legacy_detail = None;
            if !shared {
                let legacy: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1)",
                    params![restore_id],
                    |row| row.get(0),
                )?;
                if legacy && preparation.is_some() {
                    return Err(store_conflict(
                        "prepare a new restore run rather than rewriting legacy recovery metadata",
                    ));
                }
                let detail = encode_detail()
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                if legacy {
                    legacy_detail = Some(detail);
                } else {
                    conn.execute(
                        "INSERT INTO restore_run_details(restore_id,detail_blob) VALUES(?1,?2)",
                        params![restore_id, detail],
                    )?;
                }
            }
            conn.execute(
                "INSERT INTO restore_journal(restore_id,entry_id,state,detail_blob,updated_at)
                 VALUES(?1,?2,?3,?4,unixepoch())
                 ON CONFLICT(restore_id,entry_id) DO UPDATE SET
                   state=excluded.state,
                   detail_blob=COALESCE(excluded.detail_blob,restore_journal.detail_blob),
                   updated_at=excluded.updated_at",
                params![
                    restore_id,
                    entry_id,
                    state,
                    preparation.or(legacy_detail.as_deref())
                ],
            )?;
            Ok(())
        })
    }

    /// Bind the finalized consented plan once, after preparation and before
    /// any Installing intent. Preparation's metadata has no consented plan yet.
    pub fn finalize_restore_plan(
        &self,
        restore_id: [u8; 16],
        detail: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE restore_run_details SET detail_blob=?2,plan_recorded=1
                 WHERE restore_id=?1 AND plan_recorded=0
                 AND EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1)
                 AND NOT EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1 AND state!='prepared')",
                params![restore_id,detail],
            )?;
            if changed != 1 {
                return Err(store_conflict("restore plan already finalized or installation started"));
            }
            Ok(())
        })
    }

    /// Record an entry's restore state. States only advance through the
    /// §9 machine; the caller owns ordering, the table owns durability.
    pub fn put_restore_state(&self, row: &RestoreRow) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO restore_journal (restore_id, entry_id, state, detail_blob, updated_at)
                 VALUES (?1, ?2, ?3, ?4, unixepoch())
                 ON CONFLICT(restore_id, entry_id) DO UPDATE SET
                   state = excluded.state,
                   detail_blob = excluded.detail_blob,
                   updated_at = excluded.updated_at",
                params![row.restore_id, row.entry_id, row.state, row.detail_blob],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// All rows of a restore run — crash recovery reads this to decide
    /// what rolls back (INSTALLED-not-COMMITTED per §9).
    pub fn restore_rows(&self, restore_id: [u8; 16]) -> Result<Vec<RestoreRow>, EngramStoreError> {
        let (mut rows, detail) = self.restore_rows_shared(restore_id)?;
        if let Some(detail) = detail {
            for row in &mut rows {
                row.detail_blob = Some(detail.clone());
            }
        }
        Ok(rows)
    }

    /// Read progress and its shared metadata in one snapshot without expanding
    /// the run plan into every entry. Legacy runs return their original blobs.
    pub fn restore_rows_shared(
        &self,
        restore_id: [u8; 16],
    ) -> Result<(Vec<RestoreRow>, Option<Vec<u8>>), EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let detail = tx
                    .query_row(
                        "SELECT detail_blob FROM restore_run_details WHERE restore_id=?1",
                        params![restore_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                let mut stmt = tx.prepare(
                    "SELECT entry_id, state, detail_blob FROM restore_journal
                 WHERE restore_id = ?1 ORDER BY entry_id",
                )?;
                let rows = stmt
                    .query_map(params![restore_id], |r| {
                        Ok(RestoreRow {
                            restore_id,
                            entry_id: r.get(0)?,
                            state: r.get(1)?,
                            detail_blob: r.get(2)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                tx.commit()?;
                Ok((rows, detail))
            })
            .map_err(Into::into)
    }

    /// Restore runs whose durable states can require boot-time recovery.
    /// `committed` remains a candidate because that state is recorded before
    /// the undo tree is retired; the filesystem decides whether that final
    /// bookkeeping step was interrupted.
    pub fn restore_recovery_candidates(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT restore_id FROM restore_journal
                     WHERE state IN ('installing','installed','validated_offline','committed')
                     ORDER BY restore_id",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        fixed_bytes(row.get::<_, Vec<u8>>(0)?, "invalid restore id")
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .map_err(Into::into)
    }

    /// Every restore run in the journal, one summary per `restore_id`, ordered
    /// by `restore_id`.
    pub fn restore_run_summaries(&self) -> Result<Vec<RestoreRunSummary>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT restore_id, state, MAX(updated_at) FROM restore_journal
                     GROUP BY restore_id, state ORDER BY restore_id",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            fixed_bytes(row.get::<_, Vec<u8>>(0)?, "invalid restore id")?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut summaries: Vec<RestoreRunSummary> = Vec::new();
                for (restore_id, state, updated_at) in rows {
                    match summaries.last_mut() {
                        Some(last) if last.restore_id == restore_id => {
                            last.states.insert(state);
                            last.last_updated_at = last.last_updated_at.max(updated_at);
                        }
                        _ => summaries.push(RestoreRunSummary {
                            restore_id,
                            states: std::collections::BTreeSet::from([state]),
                            last_updated_at: updated_at,
                        }),
                    }
                }
                Ok(summaries)
            })
            .map_err(Into::into)
    }

    /// Delete every journal row of one restore run. The caller decides the run
    /// is finished and past retention; this only removes the rows.
    pub fn delete_restore_run(&self, restore_id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM restore_journal WHERE restore_id = ?1",
                params![restore_id],
            )?;
            conn.execute(
                "DELETE FROM restore_run_details WHERE restore_id = ?1",
                params![restore_id],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- cross-module unit restore ---------------------------------------

    /// Insert the run and its command id before the first owner network call.
    pub fn create_restore_unit_run(&self, row: &RestoreUnitRow) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO restore_unit_runs
                 (run_id, kind, unit_id, generation, command_id,
                  participant_plan_digest, state, owner_outcomes_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    row.run_id,
                    row.kind,
                    row.unit_id,
                    sql_u64(row.generation)?,
                    row.command_id,
                    row.participant_plan_digest,
                    row.state,
                    row.owner_outcomes_json,
                    row.created_at,
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn restore_unit_run(
        &self,
        run_id: [u8; 16],
    ) -> Result<Option<RestoreUnitRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let row = conn
                    .query_row(
                        "SELECT kind, unit_id, generation, command_id,
                            participant_plan_digest, state, owner_outcomes_json, created_at
                     FROM restore_unit_runs WHERE run_id = ?1",
                        params![run_id],
                        |row| {
                            let command: [u8; 16] =
                                row.get::<_, Vec<u8>>(3)?.try_into().map_err(|_| {
                                    invalid_fold_data("restore unit plan digest must be 32 bytes")
                                })?;
                            let participant_plan_digest = row
                                .get::<_, Option<Vec<u8>>>(4)?
                                .map(|bytes| fixed_bytes(bytes, "invalid participant plan digest"))
                                .transpose()?;
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, i64>(2)? as u64,
                                command,
                                participant_plan_digest,
                                row.get::<_, String>(5)?,
                                row.get::<_, Vec<u8>>(6)?,
                                row.get::<_, i64>(7)?,
                            ))
                        },
                    )
                    .optional()?;
                Ok(row.map(
                    |(
                        kind,
                        unit_id,
                        generation,
                        command_id,
                        participant_plan_digest,
                        state,
                        owner_outcomes_json,
                        created_at,
                    )| {
                        RestoreUnitRow {
                            run_id,
                            kind,
                            unit_id,
                            generation,
                            command_id,
                            participant_plan_digest,
                            state,
                            owner_outcomes_json,
                            created_at,
                        }
                    },
                ))
            })
            .map_err(Into::into)
    }

    /// Optionally constrain pending-run selection to the recorded request plan.
    pub fn pending_restore_unit_run_for_plan(
        &self,
        kind: &str,
        unit_id: &str,
        generation: u64,
        plan_digest: Option<[u8; 32]>,
    ) -> Result<Option<RestoreUnitRow>, EngramStoreError> {
        let run_id = self.inner.with_conn(|conn| {
            let value = conn
                .query_row(
                    "SELECT run_id FROM restore_unit_runs
                         WHERE kind = ?1 AND unit_id = ?2 AND generation = ?3
                            AND state <> 'completed'
                            AND (?4 IS NULL OR participant_plan_digest = ?4)
                          ORDER BY created_at DESC, run_id DESC LIMIT 1",
                    params![kind, unit_id, sql_u64(generation)?, plan_digest],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            value
                .map(|bytes| {
                    bytes
                        .try_into()
                        .map_err(|_| invalid_fold_data("restore unit run id must be 16 bytes"))
                })
                .transpose()
        })?;
        run_id
            .map(|run_id| self.restore_unit_run(run_id))
            .transpose()
            .map(|row| row.flatten())
    }

    /// Advance the orchestration state and atomically replace the durable
    /// per-owner outcome snapshot after each owner returns.
    pub fn update_restore_unit_run(
        &self,
        run_id: [u8; 16],
        state: &str,
        owner_outcomes_json: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE restore_unit_runs
                 SET state = ?2, owner_outcomes_json = ?3
                 WHERE run_id = ?1",
                params![run_id, state, owner_outcomes_json],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- lease state (§16.2, gate-4 S3) ----------------------------------

    /// Persist a lease row — called BEFORE the corresponding network
    /// call (the durability contract that makes every state resumable).
    pub fn put_lease_state(&self, row: &LeaseRow) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(row.session_ref), |conn| {
            conn.execute(
                "INSERT INTO lease_state
                   (session_ref, state, classification_term,
                    classification_token_hash, classification_cloud_durable,
                    last_token_hash, acquire_id, ack_through_seq, pub_ok,
                    renewal_deadline_unix_ms, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, unixepoch())
                 ON CONFLICT(session_ref) DO UPDATE SET
                   state = excluded.state,
                   classification_term = excluded.classification_term,
                   classification_token_hash = excluded.classification_token_hash,
                   classification_cloud_durable = excluded.classification_cloud_durable,
                   last_token_hash = excluded.last_token_hash,
                   acquire_id = excluded.acquire_id,
                   ack_through_seq = excluded.ack_through_seq,
                   pub_ok = excluded.pub_ok,
                   renewal_deadline_unix_ms = excluded.renewal_deadline_unix_ms,
                   updated_at = excluded.updated_at",
                params![
                    row.session_ref,
                    row.state.as_str(),
                    row.classification_term.map(sql_u64).transpose()?,
                    row.classification_token_hash,
                    row.classification_cloud_durable.map(i64::from),
                    row.last_token_hash,
                    row.acquire_id,
                    sql_u64(row.ack_through_seq)?,
                    row.pub_ok.as_str(),
                    row.renewal_deadline_unix_ms
                        .map(|value| sql_u64(value).map_err(|_| invalid_fold_data(
                            "renewal_deadline_unix_ms exceeds SQLite integer range"
                        )))
                        .transpose()?
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Register a lineage only once. Retrying registration must not replace a
    /// lease that has subsequently been acquired or advanced.
    pub fn initialize_lease_state(&self, row: &LeaseRow) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO lease_state
                (session_ref,state,classification_term,classification_token_hash,
                 classification_cloud_durable,last_token_hash,acquire_id,ack_through_seq,
                 pub_ok,renewal_deadline_unix_ms,updated_at)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,unixepoch())
                ON CONFLICT(session_ref) DO NOTHING",
                params![
                    row.session_ref,
                    row.state.as_str(),
                    row.classification_term.map(sql_u64).transpose()?,
                    row.classification_token_hash,
                    row.classification_cloud_durable.map(i64::from),
                    row.last_token_hash,
                    row.acquire_id,
                    sql_u64(row.ack_through_seq)?,
                    row.pub_ok.as_str(),
                    row.renewal_deadline_unix_ms.map(sql_u64).transpose()?
                ],
            )?;
            Ok(())
        })
    }

    /// Replace only the lease snapshot the driver loaded. Renewal does not hold
    /// the upload lane, so a concurrent release or publication must win over a
    /// stale network reply. The acknowledgement cursor is owned separately.
    pub fn compare_lease_state(
        &self,
        expected: &LeaseRow,
        row: &LeaseRow,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(row.session_ref), |conn| {
            let changed = conn.execute(
                "UPDATE lease_state SET state=?2, classification_term=?3,
                 classification_token_hash=?4, classification_cloud_durable=?5,
                 last_token_hash=?6, acquire_id=?7, pub_ok=?8,
                 renewal_deadline_unix_ms=?9, updated_at=unixepoch()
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
                    expected.last_token_hash
                ],
            )?;
            Ok(changed == 1)
        })
    }

    pub fn lease_loss_cause(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<LeaseLossCause>, EngramStoreError> {
        let value: Option<String> = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT loss_cause FROM lease_state WHERE session_ref = ?1",
                params![session_ref],
                |r| r.get(0),
            )
            .optional()
            .map(Option::flatten)
        })?;
        value
            .map(|value| match value.as_str() {
                "expired" => Ok(LeaseLossCause::Expired),
                "foreign_holder" => Ok(LeaseLossCause::ForeignHolder),
                _ => Err(EngramStoreError::InvalidData(format!(
                    "unknown lease loss_cause: {value}"
                ))),
            })
            .transpose()
    }

    pub fn writer_schedule(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<(u64, u64)>, EngramStoreError> {
        self.inner.with_conn(|conn| conn.query_row(
            "SELECT retry_at_unix_ms,debounce_ms FROM session_writer_schedule WHERE session_ref=?1",
            params![session_ref], |row| Ok((row.get::<_,i64>(0)? as u64,row.get::<_,i64>(1)? as u64))
        ).optional()).map_err(Into::into)
    }

    pub fn put_writer_schedule(
        &self,
        session_ref: [u8; 16],
        retry_at: u64,
        debounce_ms: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO session_writer_schedule VALUES(?1,?2,?3) ON CONFLICT(session_ref) DO UPDATE SET retry_at_unix_ms=excluded.retry_at_unix_ms,debounce_ms=excluded.debounce_ms",
                params![session_ref,sql_u64(retry_at)?,sql_u64(debounce_ms)?])?;
            Ok(())
        })
    }

    pub fn put_lease_loss_cause(
        &self,
        session_ref: [u8; 16],
        cause: Option<LeaseLossCause>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE lease_state SET loss_cause = ?2 WHERE session_ref = ?1",
                params![session_ref, cause.map(LeaseLossCause::as_str)],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn lease_states(&self) -> Result<Vec<LeaseRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(&format!("{LEASE_SELECT} ORDER BY session_ref"))?;
                let rows = stmt
                    .query_map([], decode_lease_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .map_err(Into::into)
    }

    pub fn put_root_set(&self, roots_blob: &[u8]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO root_store(id,roots_blob,updated_at) VALUES(1,?1,unixepoch())
                 ON CONFLICT(id) DO UPDATE SET roots_blob=excluded.roots_blob,updated_at=excluded.updated_at",
                params![roots_blob],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn root_set(&self) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row("SELECT roots_blob FROM root_store WHERE id=1", [], |r| {
                    r.get(0)
                })
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn put_durable_watermark(
        &self,
        session_ref: [u8; 16],
        watermark: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_watermarks(session_ref,durable_watermark,updated_at) VALUES(?1,?2,unixepoch())
                 ON CONFLICT(session_ref) DO UPDATE SET durable_watermark=MAX(durable_watermark,excluded.durable_watermark),updated_at=excluded.updated_at",
                params![session_ref, sql_u64(watermark)?],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn durable_watermark(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row(
                        "SELECT durable_watermark FROM session_watermarks WHERE session_ref=?1",
                        params![session_ref],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
                    .map(|value| value as u64))
            })
            .map_err(Into::into)
    }

    pub fn put_classification_axis(
        &self,
        session_ref: [u8; 16],
        term: u64,
        base_token_hash: [u8; 32],
        pub_ok: LeasePubOk,
        cloud_durable: bool,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("UPDATE lease_state SET classification_term = ?2, classification_token_hash = ?3, classification_cloud_durable = ?4, pub_ok = ?5, updated_at = unixepoch() WHERE session_ref = ?1", params![session_ref, sql_u64(term)?, base_token_hash, i64::from(cloud_durable), pub_ok.as_str()])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_session_root(&self, row: &SessionRootRow) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let current = conn.query_row("SELECT last_verified_token_hash, token_seq FROM session_roots WHERE session_ref = ?1", params![row.session_ref], |r| Ok((fixed_bytes::<32>(r.get::<_, Vec<u8>>(0)?, "session root hash must be 32 bytes")?, r.get::<_, i64>(1)?))).optional()?;
            if let Some((hash, seq)) = current {
                if row.token_seq < seq as u64 || (row.token_seq == seq as u64 && hash != row.last_verified_token_hash) {
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other("session root regression"))));
                }
            }
            conn.execute("INSERT INTO session_roots(session_ref,last_verified_token_hash,token_seq) VALUES(?1,?2,?3) ON CONFLICT(session_ref) DO UPDATE SET last_verified_token_hash=excluded.last_verified_token_hash, token_seq=excluded.token_seq", params![row.session_ref, row.last_verified_token_hash, sql_u64(row.token_seq)?])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn session_root(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<SessionRootRow>, EngramStoreError> {
        self.inner.with_conn(|conn| conn.query_row("SELECT last_verified_token_hash, token_seq FROM session_roots WHERE session_ref = ?1", params![session_ref], |r| Ok(SessionRootRow { session_ref, last_verified_token_hash: fixed_bytes::<32>(r.get::<_, Vec<u8>>(0)?, "session root hash must be 32 bytes")?, token_seq: r.get::<_, i64>(1)? as u64 })).optional()).map_err(Into::into)
    }

    pub fn fork_nonce(
        &self,
        session_ref: [u8; 16],
        base_token_hash: [u8; 32],
    ) -> Result<[u8; 16], EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("INSERT OR IGNORE INTO fork_nonces(session_ref,base_token_hash,nonce) VALUES(?1,?2,randomblob(16))", params![session_ref, base_token_hash])?;
            let nonce: Vec<u8> = conn.query_row("SELECT nonce FROM fork_nonces WHERE session_ref = ?1 AND base_token_hash = ?2", params![session_ref, base_token_hash], |r| r.get(0))?;
            nonce.try_into().map_err(|_| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other("invalid fork nonce"))))
        })
    }

    pub fn put_writer_claim_seq(
        &self,
        session_ref: [u8; 16],
        claim_seq: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_claim_watermarks(session_ref,claim_seq) VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET claim_seq=MAX(claim_seq,excluded.claim_seq)",
                params![session_ref, sql_u64(claim_seq)?],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn writer_claim_seq(&self, session_ref: [u8; 16]) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row(
                        "SELECT claim_seq FROM writer_claim_watermarks WHERE session_ref=?1",
                        params![session_ref],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                    .map(|value| value as u64))
            })
            .map_err(Into::into)
    }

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
            let previous = conn.query_row(SESSION_WAL_HEAD_SQL, params![session_ref], |row| {
                row.get::<_, i64>(0)
            })? as u64;
            let seq = previous.checked_add(1).ok_or_else(|| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                    "session WAL sequence exhausted",
                )))
            })?;
            conn.execute(
                "INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)",
                params![session_ref, sql_u64(seq)?, bytes],
            )?;
            if let Some(frame) = &frame {
                index_session_record(conn, session_ref, seq, frame)?;
            }
            record_session_activity_v3(conn, session_ref)?;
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
            append_record_conn(conn, session_ref, stream, from_offset, payload_len, &frame)
        })
    }

    /// Check whether a cut or earlier handoff blocks writes and whether the
    /// session's lease is writable, and append the WAL record with its index
    /// and stream end updates in one transaction. Cut sealing cannot interleave
    /// these steps, so an append cannot slip past the end fixed by a cut.
    ///
    /// Only an `Active` or `Uncertain` lease admits a record. The door appends
    /// without the per-session upload lane, so this in-transaction check is
    /// what keeps an admit out of lease transitions made by other lane
    /// holders: takeover verification imports cloud records only while the
    /// lease is `TakeoverVerify`, and a handoff persists `Handoff` before its
    /// release request.
    ///
    /// The lease row does not change when the device's short-lived cloud
    /// grant lapses, so `authorized` reports whether the caller still holds
    /// that grant. It is called inside the transaction, right before the
    /// append: a caller delayed after its own earlier check, for example
    /// waiting for the store, cannot append once the grant has lapsed and
    /// another device may have taken the container.
    pub fn append_session_door_record(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        from_offset: u64,
        payload_len: u64,
        authorized: impl Fn() -> bool,
        frame: impl Fn(u64) -> Result<Vec<u8>, String>,
    ) -> Result<DoorAppend, EngramStoreError> {
        if stream.is_empty() || stream.len() > 64 {
            return Err(EngramStoreError::InvalidData(
                "invalid session stream label".into(),
            ));
        }
        cut_admission_interleave();
        self.with_session_change(Some(session_ref), |conn| {
            if let Some((cut_id, handed_off)) = cut_fence(conn, session_ref)? {
                return Ok(DoorAppend::Fenced { cut_id, handed_off });
            }
            let lease = conn
                .query_row(
                    "SELECT state FROM lease_state WHERE session_ref=?1",
                    params![session_ref],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .map(|state| {
                    LeaseState::parse(&state)
                        .ok_or_else(|| index_error(&format!("unknown lease state {state}")))
                })
                .transpose()?;
            if !matches!(lease, Some(LeaseState::Active | LeaseState::Uncertain)) {
                return Ok(DoorAppend::LeaseNotWritable(lease));
            }
            if !authorized() {
                return Ok(DoorAppend::AuthorityLapsed);
            }
            append_record_conn(
                conn,
                session_ref,
                stream,
                Some(from_offset),
                payload_len,
                &frame,
            )
            .map(DoorAppend::Record)
        })
    }

    pub fn session_cut_fence(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<([u8; 16], bool)>, EngramStoreError> {
        self.inner
            .with_conn(|conn| cut_fence(conn, session_ref))
            .map_err(Into::into)
    }

    /// Record lease loss established by a verified cloud read (expired or held
    /// by another device), and downgrade the matching lease row to local-only
    /// in one transaction. A newer renewal or acquisition must remain unchanged.
    pub fn record_cut_lease_loss(
        &self,
        expected: &LeaseRow,
        term: u64,
        token_hash: [u8; 32],
        foreign: bool,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            Ok(conn.execute("UPDATE lease_state SET state='local_only',classification_term=?2,classification_token_hash=?3,classification_cloud_durable=NULL,acquire_id=NULL,renewal_deadline_unix_ms=NULL,loss_cause=?4 WHERE session_ref=?1 AND state=?5 AND classification_term IS ?6 AND acquire_id IS ?7 AND renewal_deadline_unix_ms IS ?8 AND last_token_hash IS ?9 AND pub_ok=?10",params![expected.session_ref,sql_u64(term)?,token_hash,if foreign {"foreign_holder"} else {"expired"},expected.state.as_str(),expected.classification_term.map(sql_u64).transpose()?,expected.acquire_id,expected.renewal_deadline_unix_ms.map(sql_u64).transpose()?,expected.last_token_hash,expected.pub_ok.as_str()])?==1)
        })
    }

    pub fn session_cut(&self, id: [u8; 16]) -> Result<Option<CutRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| cut_load(conn, id))
            .map_err(Into::into)
    }
    pub fn session_cuts(&self) -> Result<Vec<CutRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut q = conn.prepare("SELECT data FROM session_cuts ORDER BY cut_id")?;
                let rows = q
                    .query_map([], |r| {
                        let data: Vec<u8> = r.get(0)?;
                        serde_json::from_slice(&data).map_err(|e| index_error(&e.to_string()))
                    })?
                    .collect();
                rows
            })
            .map_err(Into::into)
    }

    /// Resolve reused cut IDs before checking current stream ends and digests;
    /// insert a new cut and perform those checks in one writer transaction.
    /// Serializing this transaction with record admission fixes the named ends
    /// and blocks further container appends.
    pub fn seal_session_cut(
        &self,
        id: [u8; 16],
        items: &[engram_core::cut::CutItem],
        author: [u8; 16],
    ) -> Result<CutOutcome, EngramStoreError> {
        Ok(self
            .seal_session_cut_with_cancelled_floors(id, items, author)?
            .outcome)
    }

    /// Seal and return the unplanned trim requests cancelled by the reservation.
    /// Cancellations are saved with the cut so an identical retry returns them too.
    pub fn seal_session_cut_with_cancelled_floors(
        &self,
        id: [u8; 16],
        items: &[engram_core::cut::CutItem],
        author: [u8; 16],
    ) -> Result<SealSessionCut, EngramStoreError> {
        let encoded = engram_core::cut::encode_items(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        let digest = engram_core::cut::items_digest(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        let mut cancelled_floors = Vec::new();
        let outcome = self.with_conn_fenced(|conn| {
            if let Some(row) = cut_load(conn, id)? { return Ok(if row.digest == digest && row.local { CutOutcome::Row(row) } else { CutOutcome::refused("id_reused") }); }
            for session in items.iter().map(|item| item.session_ref).collect::<std::collections::BTreeSet<_>>() {
                if retention::has_compaction_plan(conn, session)? { return Ok(CutOutcome::refused("cut_trim_in_flight")); }
                if retention::reserving_cuts(conn, session)?.len() >= 16 { return Ok(CutOutcome::refused("cut_reservations_full")); }
            }
            for item in items {
                let end: Option<i64> = conn.query_row("SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2", params![item.session_ref, item.stream], |r| r.get(0)).optional()?;
                let fail = |code: &str| CutOutcome::Refused { code: code.into(), session_ref: Some(item.session_ref), stream: Some(item.stream.clone()), end: end.map(|v| v as u64) };
                let Some(end) = end else { return Ok(fail("cut_item_unknown")); };
                if end as u64 != item.end_offset { return Ok(fail("cut_end_mismatch")); }
                let Some((_,chaining,tail)) = retention::indexed_state(conn,item.session_ref,&item.stream,item.end_offset)? else { return Ok(fail("cut_item_unknown")); };
                let running = engram_core::session_index::RunningSha256::from_parts(chaining.try_into().map_err(|_| index_error("bad chaining"))?, &tail, item.end_offset).ok_or_else(|| index_error("bad running hash"))?;
                if running.finish() != item.digest { return Ok(fail("cut_digest_mismatch")); }
            }
            let row = CutRow { cut_id: id, items: encoded.clone(), digest, author, local: true, state: CutState::Pending, publish_sent: false, fenced: true, abort_requested: false, failure: None, handoff: BTreeMap::new(), takeover: BTreeMap::new(), handoff_started: false };
            cut_save(conn, &row)?;
            for item in items { conn.execute("INSERT OR IGNORE INTO session_cut_containers(cut_id,session_ref) VALUES(?1,?2)", params![id,item.session_ref])?; }
            cancelled_floors = retention::cancel_unplanned_floors(conn, items)?;
            conn.execute("INSERT INTO session_cut_cancelled_floors(cut_id,data) VALUES(?1,?2)", params![id,serde_json::to_vec(&cancelled_floors).map_err(|e| index_error(&e.to_string()))?])?;
            Ok(CutOutcome::Row(row))
        })?;
        if matches!(outcome, CutOutcome::Row(_)) && cancelled_floors.is_empty() {
            cancelled_floors = self.inner.with_conn(|conn| {
                let bytes: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT data FROM session_cut_cancelled_floors WHERE cut_id=?1",
                        params![id],
                        |r| r.get(0),
                    )
                    .optional()?;
                bytes
                    .map(|bytes| {
                        serde_json::from_slice(&bytes).map_err(|e| index_error(&e.to_string()))
                    })
                    .transpose()
                    .map(|v| v.unwrap_or_default())
            })?;
        }
        Ok(SealSessionCut {
            outcome,
            cancelled_floors,
        })
    }

    /// Recheck local stream ends, including ends imported from cloud during lease
    /// acquisition, before upload and when reserving the manifest write; an
    /// advanced stream end makes the sealed cut stale.
    pub fn prepare_session_cut(
        &self,
        id: [u8; 16],
        publish: bool,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let Some(mut row) = cut_load(conn,id)? else { return Ok(CutOutcome::refused("not_found")); };
            if row.state != CutState::Pending { return Ok(CutOutcome::Row(row)); }
            for item in cut_items(&row)? {
                let end: i64 = conn.query_row("SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2", params![item.session_ref,item.stream], |r| r.get(0))?;
                if end as u64 != item.end_offset {
                    row.state = CutState::Failed; row.fenced = false;
                    row.failure = Some(serde_json::json!({"sessionRef":cut_hex(&item.session_ref),"code":"cut_end_stale","stream":item.stream,"endOffset":end}).to_string());
                    cut_save(conn,&row)?; return Ok(CutOutcome::Row(row));
                }
            }
            if publish {
                for item in cut_items(&row)? {
                    if let Some(mirror) = retention::confirmed_state(conn, item.session_ref)? {
                        if !mirror.reservations.contains(&id) { return Ok(CutOutcome::Row(row)); }
                    }
                }
                row.publish_sent = true; cut_save(conn,&row)?;
            }
            Ok(CutOutcome::Row(row))
        })
    }

    /// The cut states published, aborted and failed cannot replace one another,
    /// so a late manifest PUT reply cannot undo an abort.
    pub fn resolve_session_cut(
        &self,
        id: [u8; 16],
        state: CutState,
        failure: Option<String>,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let Some(mut row) = cut_load(conn, id)? else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if row.state == CutState::Pending && state != CutState::Pending {
                row.state = state;
                row.failure = failure.clone();
                if matches!(state, CutState::Aborted | CutState::Failed) {
                    row.fenced = false;
                }
                cut_save(conn, &row)?;
                if state == CutState::Aborted {
                    retention::save_released_cut(conn, id, ReleasedCutOutcome::Aborted)?;
                }
            }
            Ok(CutOutcome::Row(row))
        })
    }

    /// Aborting a cut whose manifest write was reserved requires a cloud worker
    /// receipt, since the write may already have committed. A cut aborted before
    /// that reservation needs no cloud write.
    pub fn abort_session_cut(&self, id: [u8; 16]) -> Result<CutOutcome, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let Some(mut row) = cut_load(conn, id)? else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if !row.local {
                return Ok(CutOutcome::refused("not_found"));
            }
            if row.handoff_started || !row.handoff.is_empty() {
                return Ok(CutOutcome::refused("cut_handoff_started"));
            }
            for item in cut_items(&row)? {
                let loss: Option<String> = conn
                    .query_row(
                        "SELECT loss_cause FROM lease_state WHERE session_ref=?1",
                        params![item.session_ref],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                let latch: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_handed_off WHERE session_ref=?1)",
                    params![item.session_ref],
                    |r| r.get(0),
                )?;
                if latch || loss.as_deref() == Some("foreign_holder") {
                    return Ok(CutOutcome::refused("cut_handoff_started"));
                }
            }
            if row.state == CutState::Pending && row.publish_sent {
                return Ok(CutOutcome::Row(row));
            }
            if row.state != CutState::Failed {
                if row.state == CutState::Pending {
                    row.state = CutState::Aborted;
                }
                row.abort_requested = true;
                row.fenced = false;
                cut_save(conn, &row)?;
            }
            Ok(CutOutcome::Row(row))
        })
    }

    pub fn start_cut_handoff(&self, id: [u8; 16]) -> Result<CutOutcome, EngramStoreError> {
        self.with_session_change(None, |conn| {
            let Some(mut row) = cut_load(conn,id)? else { return Ok(CutOutcome::refused("not_found")); };
            if !row.local { return Ok(CutOutcome::refused("not_found")); }
            if row.state != CutState::Published { return Ok(CutOutcome::refused("cut_not_published")); }
            if row.abort_requested { return Ok(CutOutcome::refused("cut_handoff_started")); }
            for item in cut_items(&row)? {
                let session = cut_hex(&item.session_ref);
                if let Some(status) = row.handoff.get_mut(&session) {
                    if status.starts_with("failed:") { *status = "in_progress".into(); }
                } else {
                    row.handoff.insert(session,"in_progress".into());
                    conn.execute("INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",params![item.session_ref,id])?;
                }
            }
            row.handoff_started = true; row.fenced = false; cut_save(conn,&row)?;
            Ok(CutOutcome::Row(row))
        })
    }

    /// Persist the incoming manifest, already signature-verified by the caller,
    /// and each container's takeover job before network I/O. The saved jobs let
    /// lease acquisition and cloud-record import resume after restart.
    pub fn start_cut_takeover(
        &self,
        id: [u8; 16],
        items: &[engram_core::cut::CutItem],
        author: [u8; 16],
    ) -> Result<CutOutcome, EngramStoreError> {
        let encoded = engram_core::cut::encode_items(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        let digest = engram_core::cut::items_digest(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.with_conn_fenced(|conn| {
            if let Some(row) = cut_load(conn, id)? {
                return Ok(if row.local {
                    CutOutcome::refused("invalid_request")
                } else if row.digest != digest {
                    CutOutcome::refused("id_reused")
                } else {
                    CutOutcome::Row(row)
                });
            }
            let takeover = items
                .iter()
                .map(|i| (cut_hex(&i.session_ref), "in_progress".into()))
                .collect();
            let row = CutRow {
                cut_id: id,
                items: encoded.clone(),
                digest,
                author,
                local: false,
                state: CutState::Published,
                publish_sent: false,
                fenced: false,
                abort_requested: false,
                failure: None,
                handoff: BTreeMap::new(),
                takeover,
                handoff_started: false,
            };
            cut_save(conn, &row)?;
            Ok(CutOutcome::Row(row))
        })
    }

    /// Compare the previous per-container result so late retries cannot rewind it.
    pub fn advance_cut_move(
        &self,
        id: [u8; 16],
        takeover: bool,
        session: [u8; 16],
        previous: &str,
        next: &str,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let Some(mut row) = cut_load(conn, id)? else {
                return Ok(CutOutcome::refused("not_found"));
            };
            let key = cut_hex(&session);
            let progress = if takeover {
                &mut row.takeover
            } else {
                &mut row.handoff
            };
            if progress.get(&key).is_some_and(|v| v == previous)
                && !matches!(previous, "taken" | "released" | "taken_over")
            {
                progress.insert(key, next.into());
                cut_save(conn, &row)?;
            }
            Ok(CutOutcome::Row(row))
        })
    }

    /// Only a signature-verified incoming cut may clear the per-container handoff
    /// latches, which reject local appends after handoff. Clearing them allows
    /// the containers to be written here again after a move back.
    pub fn accept_cut_containers(
        &self,
        items: &[engram_core::cut::CutItem],
    ) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let mut lifted = Vec::new();
            for item in items {
                if conn.execute(
                    "DELETE FROM session_handed_off WHERE session_ref=?1",
                    params![item.session_ref],
                )? != 0
                {
                    lifted.push(item.session_ref);
                }
            }
            Ok(lifted)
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
        let row = self
            .inner
            .with_conn(|conn| retention::indexed_state(conn, session_ref, stream, end_offset))?;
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
    /// A missing or broken index chain (including records written before the
    /// per-record index was introduced in migration 49)
    /// yields `None` or the last indexed end, possibly below true coverage.
    /// This never infers coverage from pruned payloads or another stream.
    pub fn session_stream_covered_offset(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        last_seq: u64,
    ) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| retention::covered_offset(conn, session_ref, stream, last_seq))
            .map_err(Into::into)
    }

    pub fn session_stream_offsets(
        &self,
        session_ref: [u8; 16],
    ) -> Result<std::collections::BTreeMap<String, u64>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut statement = conn.prepare("SELECT stream,end_offset FROM session_stream_offsets WHERE session_ref=?1 ORDER BY stream")?;
            let offsets = statement.query_map(params![session_ref], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64)))?.collect::<Result<_, _>>()?;
            Ok(offsets)
        }).map_err(Into::into)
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
        self.inner.with_conn(|conn| {
            let journal: Option<Vec<u8>> = conn.query_row(
                "SELECT fold_recovery_journal FROM writer_fold_state WHERE session_ref=?1",
                params![session], |row| row.get(0)).optional()?.flatten();
            let seq = confirmed_seq(journal.as_deref()).map_err(|error| index_error(&error))?;
            let end = conn.query_row(
                "SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2",
                params![session, stream], |row| row.get::<_, i64>(0)).optional()?.unwrap_or(0) as u64;
            let cloud = retention::covered_offset(conn, session, stream, seq)?.unwrap_or(0);
            Ok((end, cloud))
        }).map_err(Into::into)
    }

    /// Merge verified cloud stream ends during takeover; local admission can
    /// already extend that prefix, so importing it must never rewind a cursor.
    pub fn import_session_stream_offsets(
        &self,
        session_ref: [u8; 16],
        offsets: &std::collections::BTreeMap<String, u64>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session_ref), |conn| {
            let mut insert = conn.prepare("INSERT INTO session_stream_offsets(session_ref,stream,end_offset) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET end_offset=excluded.end_offset WHERE end_offset<excluded.end_offset")?;
            for (stream, offset) in offsets {
                let end = i64::try_from(*offset).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                insert.execute(params![session_ref, stream, end])?;
            }
            Ok(())
        })
    }

    pub fn session_wal_watermark(&self, session_ref: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(SESSION_WAL_HEAD_SQL, params![session_ref], |row| {
                    row.get::<_, i64>(0)
                })
                .map(|value| value as u64)
            })
            .map_err(Into::into)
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
        self.inner.with_conn(|conn| {
            let mut statement=conn.prepare("SELECT seq,bytes FROM session_wal_records WHERE session_ref=?1 AND seq>=?2 AND seq<=?3 ORDER BY seq")?;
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
        }).map_err(Into::into)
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
        self.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT seq,bytes FROM session_wal_records
                 WHERE session_ref=?1 AND seq>=?2 AND seq<=?3 ORDER BY seq",
                )?;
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
            .map_err(Into::into)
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
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT MIN(seq),MAX(seq) FROM session_wal_records WHERE session_ref=?1",
                    params![session_ref],
                    |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?)),
                )
            })
            .map(|range| match range {
                (Some(first), Some(last)) => Some((first as u64, last as u64)),
                _ => None,
            })
            .map_err(Into::into)
    }

    /// One WAL seq's bytes, or `None` when this store does not hold that seq
    /// (a fold pruned it, or it was never stored on this device). Unlike
    /// `read_session_wal`, a missing seq is an answer, not an error.
    pub fn read_held_session_wal(
        &self,
        session_ref: [u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT bytes FROM session_wal_records WHERE session_ref=?1 AND seq=?2",
                    params![session_ref, sql_u64(seq)?],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn put_writer_uploaded_through(
        &self,
        session_ref: [u8; 16],
        uploaded_through: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET uploaded_through=MAX(uploaded_through,excluded.uploaded_through)",
                params![session_ref, sql_u64(uploaded_through)?],
            )?;
            // Upload completion is not publication evidence. Only confirmed
            // fold completion may prune records below the retention boundary.
            Ok(())
        })?;
        Ok(())
    }

    pub fn writer_uploaded_through(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row(
                        "SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1",
                        params![session_ref],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                    .map(|value| value as u64))
            })
            .map_err(Into::into)
    }

    /// Persist writer fold counters independently from uploaded-tail state so
    /// the next admission evaluates the same fold triggers after a restart.
    pub fn put_writer_fold_state(&self, state: &WriterFoldState) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_fold_state(session_ref,barrier_count,tail_bytes,last_fold_unix_ms)
                 VALUES(?1,?2,?3,?4)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   barrier_count=excluded.barrier_count,
                   tail_bytes=excluded.tail_bytes,
                   last_fold_unix_ms=excluded.last_fold_unix_ms",
                params![
                    state.session_ref,
                    sql_u64(state.barrier_count)?,
                    sql_u64(state.tail_bytes)?,
                    sql_u64(state.last_fold_unix_ms)?,
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn writer_fold_state(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<WriterFoldState>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT barrier_count,tail_bytes,last_fold_unix_ms
                     FROM writer_fold_state WHERE session_ref=?1",
                    params![session_ref],
                    |row| {
                        Ok(WriterFoldState {
                            session_ref,
                            barrier_count: row.get::<_, i64>(0)? as u64,
                            tail_bytes: row.get::<_, i64>(1)? as u64,
                            last_fold_unix_ms: row.get::<_, i64>(2)? as u64,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    /// Read live unpublished publication progress in one aggregate query.
    /// Claim payloads are intentionally not selected: status only needs row counts.
    pub fn publication_progress(
        &self,
        now_ms: u64,
    ) -> Result<Vec<PublicationProgressRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT g.device_seq, r.expires_at, COUNT(c.batch_seq), COUNT(c.uploaded_at)
                     FROM generations AS g
                     LEFT JOIN publication_attempts AS a ON a.generation_seq=g.device_seq
                     JOIN publication_reservations AS r ON r.pub_id=COALESCE(a.pub_id,g.pub_id)
                     LEFT JOIN publication_claim_batches AS c ON c.pub_id=r.pub_id
                     WHERE g.published=0 AND r.expires_at>?1
                     GROUP BY g.device_seq,r.expires_at
                     ORDER BY g.device_seq",
                )?;
                let rows = statement.query_map(params![sql_u64(now_ms)?], |row| {
                    Ok(PublicationProgressRow {
                        generation_seq: row.get::<_, i64>(0)? as u64,
                        expires_at: row.get::<_, i64>(1)? as u64,
                        claimed_batches: row.get::<_, i64>(2)? as u64,
                        uploaded_batches: row.get::<_, i64>(3)? as u64,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .map_err(Into::into)
    }

    pub fn publication_attempt(
        &self,
        generation_seq: u64,
    ) -> Result<Option<PublicationAttemptRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                    params![sql_u64(generation_seq)?],
                    |row| {
                        Ok(PublicationAttemptRow {
                            generation_seq,
                            pub_id: fixed_bytes(row.get(0)?, "publication attempt id")?,
                            attempt: u32::try_from(row.get::<_, i64>(1)?).map_err(|_| {
                                rusqlite::Error::IntegralValueOutOfRange(1, i64::MAX)
                            })?,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn put_last_publish_failure(
        &self,
        failure: &LastPublishFailureRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO last_publish_failure(id,generation_seq,code,at_unix,used_bytes,quota_bytes)
                 VALUES(1,?1,?2,?3,?4,?5)
                 ON CONFLICT(id) DO UPDATE SET
                     generation_seq=excluded.generation_seq,
                     code=excluded.code,
                     at_unix=excluded.at_unix,
                     used_bytes=excluded.used_bytes,
                     quota_bytes=excluded.quota_bytes",
                params![
                    sql_u64(failure.generation_seq)?,
                    failure.code,
                    sql_u64(failure.at)?,
                    failure.used_bytes.map(sql_u64).transpose()?,
                    failure.quota_bytes.map(sql_u64).transpose()?,
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn last_publish_failure(&self) -> Result<Option<LastPublishFailureRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT generation_seq,code,at_unix,used_bytes,quota_bytes
                     FROM last_publish_failure WHERE id=1",
                    [],
                    |row| {
                        Ok(LastPublishFailureRow {
                            generation_seq: row.get::<_, i64>(0)? as u64,
                            code: row.get(1)?,
                            at: row.get::<_, i64>(2)? as u64,
                            used_bytes: row.get::<_, Option<i64>>(3)?.map(|value| value as u64),
                            quota_bytes: row.get::<_, Option<i64>>(4)?.map(|value| value as u64),
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn clear_last_publish_failure(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM last_publish_failure WHERE id=1", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_publication_attempt(
        &self,
        attempt: &PublicationAttemptRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_attempts(generation_seq,pub_id,attempt) VALUES(?1,?2,?3)",
                params![
                    sql_u64(attempt.generation_seq)?,
                    attempt.pub_id,
                    i64::from(attempt.attempt),
                ],
            )?;
            let stored = conn.query_row(
                "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                params![sql_u64(attempt.generation_seq)?],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )?;
            if stored != (attempt.pub_id.to_vec(), i64::from(attempt.attempt)) {
                return Err(store_conflict("publication attempt is immutable"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn rotate_publication_attempt(
        &self,
        generation_seq: u64,
        expected_pub_id: [u8; 16],
        next_pub_id: [u8; 16],
    ) -> Result<PublicationAttemptRow, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE publication_attempts
                 SET pub_id=?1,attempt=attempt+1
                 WHERE generation_seq=?2 AND pub_id=?3",
                params![next_pub_id, sql_u64(generation_seq)?, expected_pub_id],
            )?;
            let stored = conn.query_row(
                "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                params![sql_u64(generation_seq)?],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )?;
            if changed == 0 && stored.0 != next_pub_id.to_vec() {
                return Err(store_conflict("publication attempt identity changed"));
            }
            for table in [
                "publication_claim_batches",
                "publication_reservations",
                "publication_sources",
                "publication_upload_receipts",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE pub_id=?1"),
                    params![expected_pub_id],
                )?;
            }
            Ok(PublicationAttemptRow {
                generation_seq,
                pub_id: fixed_bytes(stored.0, "publication attempt id")?,
                attempt: u32::try_from(stored.1)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, stored.1))?,
            })
        })
    }

    pub fn put_publication_replan_exclusions(
        &self,
        object_ids: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let mut insert = conn.prepare(
                "INSERT OR IGNORE INTO publication_replan_exclusions(object_id) VALUES(?1)",
            )?;
            for object_id in object_ids {
                insert.execute(params![object_id])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn publication_replan_exclusions(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT object_id FROM publication_replan_exclusions ORDER BY object_id",
                )?;
                let rows = statement
                    .query_map([], |row| fixed_bytes(row.get(0)?, "replan object id"))?
                    .collect();
                rows
            })
            .map_err(Into::into)
    }

    /// Reserve sources are immutable so a resumed publish proves reuse against
    /// exactly the generations the server admitted on the first attempt.
    pub fn put_publication_sources(
        &self,
        pub_id: [u8; 16],
        sources: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_sources(pub_id,sources_json) VALUES(?1,?2)",
                params![pub_id, sources],
            )?;
            let stored: Vec<u8> = conn.query_row(
                "SELECT sources_json FROM publication_sources WHERE pub_id=?1",
                params![pub_id],
                |r| r.get(0),
            )?;
            if stored != sources {
                return Err(store_conflict("publication sources are immutable"));
            }
            Ok(())
        })
    }

    pub fn publication_sources(
        &self,
        pub_id: [u8; 16],
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT sources_json FROM publication_sources WHERE pub_id=?1",
                params![pub_id],
                |r| r.get(0),
            )
            .optional()
        })?)
    }

    /// A confirmed reservation must not be replayed after claims spend its
    /// allotment. This marker is written before sending the first claim.
    pub fn mark_publication_reserved(&self, pub_id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if conn.execute(
                "UPDATE publication_sources SET reserved=1 WHERE pub_id=?1",
                params![pub_id],
            )? != 1
            {
                return Err(store_conflict("publication sources missing"));
            }
            Ok(())
        })
    }

    pub fn publication_reserved(&self, pub_id: [u8; 16]) -> Result<bool, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT reserved FROM publication_sources WHERE pub_id=?1",
                params![pub_id],
                |r| r.get(0),
            )
            .optional()
            .map(|v| v.unwrap_or(false))
        })?)
    }

    /// Only a confirmed edge reply supplies an upload receipt. Keeping it per
    /// object avoids repeating the successful prefix of an interrupted batch.
    pub fn put_publication_upload_receipt(
        &self,
        pub_id: [u8; 16],
        object_id: [u8; 16],
        receipt: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_upload_receipts VALUES(?1,?2,?3)",
                params![pub_id, object_id, receipt],
            )?;
            let stored: Vec<u8> = conn.query_row(
                "SELECT receipt FROM publication_upload_receipts WHERE pub_id=?1 AND object_id=?2",
                params![pub_id, object_id],
                |r| r.get(0),
            )?;
            if stored != receipt {
                return Err(store_conflict("publication upload receipt is immutable"));
            }
            Ok(())
        })
    }

    pub fn publication_upload_receipts(
        &self,
        pub_id: [u8; 16],
    ) -> Result<BTreeMap<[u8; 16], [u8; 16]>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT object_id,receipt FROM publication_upload_receipts WHERE pub_id=?1",
            )?;
            let rows = stmt
                .query_map(params![pub_id], |r| {
                    Ok((
                        fixed_bytes(r.get(0)?, "upload object id")?,
                        fixed_bytes(r.get(1)?, "upload receipt")?,
                    ))
                })?
                .collect();
            rows
        })?)
    }

    pub fn put_publication_reservation(
        &self,
        reservation: &PublicationReservationRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_reservations(pub_id,bytes,expires_at) VALUES(?1,?2,?3)",
                params![
                    reservation.pub_id,
                    sql_u64(reservation.bytes)?,
                    sql_u64(reservation.expires_at)?,
                ],
            )?;
            let stored = conn.query_row(
                "SELECT bytes,expires_at FROM publication_reservations WHERE pub_id=?1",
                params![reservation.pub_id],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )?;
            if stored != (reservation.bytes, reservation.expires_at) {
                return Err(store_conflict("publication reservation is immutable"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn publication_reservation(
        &self,
        pub_id: [u8; 16],
    ) -> Result<Option<PublicationReservationRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT bytes,expires_at FROM publication_reservations WHERE pub_id=?1",
                    params![pub_id],
                    |row| {
                        Ok(PublicationReservationRow {
                            pub_id,
                            bytes: row.get::<_, i64>(0)? as u64,
                            expires_at: row.get::<_, i64>(1)? as u64,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn put_publication_claim_batch(
        &self,
        batch: &PublicationClaimBatchRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_claim_batches(pub_id,batch_seq,claims_json,reply_json) VALUES(?1,?2,?3,?4)",
                params![
                    batch.pub_id,
                    sql_u64(batch.batch_seq)?,
                    batch.claims_json,
                    batch.reply_json,
                ],
            )?;
            let stored = conn.query_row(
                "SELECT claims_json,reply_json FROM publication_claim_batches WHERE pub_id=?1 AND batch_seq=?2",
                params![batch.pub_id, sql_u64(batch.batch_seq)?],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )?;
            if stored.0 != batch.claims_json || stored.1 != batch.reply_json {
                return Err(store_conflict("publication claim batch is immutable"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn publication_claim_batches(
        &self,
        pub_id: [u8; 16],
    ) -> Result<Vec<PublicationClaimBatchRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT batch_seq,claims_json,reply_json FROM publication_claim_batches WHERE pub_id=?1 ORDER BY batch_seq",
            )?;
            let rows = statement.query_map(params![pub_id], |row| {
                Ok(PublicationClaimBatchRow {
                    pub_id,
                    batch_seq: row.get::<_, i64>(0)? as u64,
                    claims_json: row.get(1)?,
                    reply_json: row.get(2)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        }).map_err(Into::into)
    }

    /// Record that every object this claim batch classified as an upload has
    /// been PUT and read back intact. Call it only after the last object's
    /// readback passed: a resumed publish skips a marked batch entirely, so a
    /// marker written early would let a generation commit with objects that
    /// never reached the cloud.
    ///
    /// Refuses when the batch row does not exist, so a marker cannot be
    /// recorded for a batch this device never durably claimed.
    pub fn mark_publication_claim_batch_uploaded(
        &self,
        pub_id: [u8; 16],
        batch_seq: u64,
        uploaded_at: u64,
    ) -> Result<(), EngramStoreError> {
        let changed = self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE publication_claim_batches SET uploaded_at=COALESCE(uploaded_at,?3)
                 WHERE pub_id=?1 AND batch_seq=?2",
                params![pub_id, sql_u64(batch_seq)?, sql_u64(uploaded_at)?],
            )
        })?;
        if changed != 1 {
            return Err(EngramStoreError::InvalidData(format!(
                "no durable claim batch {batch_seq} to mark uploaded"
            )));
        }
        Ok(())
    }

    /// Sequence numbers of this publication's claim batches whose uploads were
    /// confirmed by [`Self::mark_publication_claim_batch_uploaded`].
    pub fn publication_uploaded_claim_batches(
        &self,
        pub_id: [u8; 16],
    ) -> Result<std::collections::BTreeSet<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT batch_seq FROM publication_claim_batches
                     WHERE pub_id=?1 AND uploaded_at IS NOT NULL ORDER BY batch_seq",
                )?;
                let rows = statement
                    .query_map(params![pub_id], |row| Ok(row.get::<_, i64>(0)? as u64))?
                    .collect::<Result<std::collections::BTreeSet<_>, _>>();
                rows
            })
            .map_err(Into::into)
    }

    pub fn put_session_protected_union(
        &self,
        session_ref: [u8; 16],
        token_object_id: [u8; 16],
        token_seq: u64,
        roots: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        let mut roots = roots.to_vec();
        roots.sort_unstable();
        roots.dedup();
        let roots_wire: Vec<u8> = roots.iter().flatten().copied().collect();
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_protected_unions(session_ref,token_object_id,token_seq,roots)
                 VALUES(?1,?2,?3,?4)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   token_object_id=excluded.token_object_id,
                   token_seq=excluded.token_seq,
                   roots=excluded.roots
                 WHERE excluded.token_seq > session_protected_unions.token_seq
                    OR (excluded.token_seq = session_protected_unions.token_seq
                        AND excluded.token_object_id = session_protected_unions.token_object_id
                        AND excluded.roots = session_protected_unions.roots)",
                params![session_ref, token_object_id, sql_u64(token_seq)?, roots_wire],
            )?;
            let stored = conn.query_row("SELECT token_object_id,token_seq,roots FROM session_protected_unions WHERE session_ref=?1", params![session_ref], |r| Ok((r.get::<_, Vec<u8>>(0)?,r.get::<_, u64>(1)?,r.get::<_, Vec<u8>>(2)?)))?;
            if stored != (token_object_id.to_vec(), token_seq, roots_wire) {
                return Err(store_conflict("session protected union would regress or change binding"));
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Replace a speculative publication binding with an authenticated cloud
    /// head after takeover. The caller must revalidate that head under its
    /// acquired lease; this transaction fences the local lease and the exact
    /// union snapshot, without releasing cloud holds or changing recovery data.
    pub fn restore_takeover_session_protected_union(
        &self,
        expected: &SessionProtectedUnionRow,
        expected_term: u64,
        token_object_id: [u8; 16],
        token_seq: u64,
        roots: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        let expected_roots: Vec<u8> = expected.roots.iter().flatten().copied().collect();
        let mut roots = roots.to_vec();
        roots.sort_unstable();
        roots.dedup();
        let roots_wire: Vec<u8> = roots.iter().flatten().copied().collect();
        self.with_conn_fenced(|conn| {
            let acquired: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1
                 AND state='takeover_verify' AND acquire_id IS NULL AND classification_term=?2)",
                params![expected.session_ref, sql_u64(expected_term)?],
                |row| row.get(0),
            )?;
            if !acquired {
                return Err(store_conflict("takeover protected union lease changed or acquisition incomplete"));
            }
            let stored = conn.query_row(
                "SELECT token_object_id,token_seq,roots FROM session_protected_unions WHERE session_ref=?1",
                params![expected.session_ref],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u64>(1)?, row.get::<_, Vec<u8>>(2)?)),
            ).optional()?;
            if stored != Some((expected.token_object_id.to_vec(), expected.token_seq, expected_roots.clone())) {
                return Err(store_conflict("takeover protected union snapshot changed"));
            }
            let sent: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM writer_fold_state WHERE session_ref=?1
                 AND pending_fold IS NOT NULL AND cas_sent=1)",
                params![expected.session_ref],
                |row| row.get(0),
            )?;
            if sent {
                return Err(store_conflict("takeover protected union has a sent pending fold"));
            }
            if expected.token_seq <= token_seq {
                return Err(store_conflict("takeover protected union is not ahead of cloud head"));
            }
            let changed = conn.execute(
                "UPDATE session_protected_unions SET token_object_id=?2,token_seq=?3,roots=?4
                 WHERE session_ref=?1 AND token_object_id=?5 AND token_seq=?6 AND roots=?7",
                params![expected.session_ref, token_object_id, sql_u64(token_seq)?, roots_wire,
                    expected.token_object_id, sql_u64(expected.token_seq)?, expected_roots],
            )?;
            if changed != 1 {
                return Err(store_conflict("takeover protected union snapshot changed"));
            }
            Ok(())
        })
    }

    /// Replace a legacy orphan with the union of a fold whose signed header the
    /// caller has found in authenticated cloud ancestry. The completing plan
    /// must still be the exact pending plan in the store.
    pub fn restore_confirmed_fold_session_protected_union(
        &self,
        expected: &SessionProtectedUnionRow,
        completing: &WriterFoldPlan,
        token_object_id: [u8; 16],
        roots: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        self.restore_confirmed_session_protected_union(
            expected,
            Some(completing),
            token_object_id,
            completing.token_seq,
            roots,
        )
    }

    /// Replace a legacy orphan after the caller reads back the exact accepted
    /// cloud head (sequence, object id, blob hash and header hash). A tail
    /// publication has no completing fold plan, so any pending fold prevents
    /// this repair. Ordinary writes retain their monotonic binding checks.
    pub fn restore_confirmed_tail_session_protected_union(
        &self,
        expected: &SessionProtectedUnionRow,
        token_object_id: [u8; 16],
        token_seq: u64,
        roots: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        self.restore_confirmed_session_protected_union(
            expected,
            None,
            token_object_id,
            token_seq,
            roots,
        )
    }

    // Both proofs establish an accepted token without requiring a new lease.
    // Fence the observed union, pending plan and confirmation watermarks in one
    // transaction so delayed proof cannot replace a live or confirmed binding.
    fn restore_confirmed_session_protected_union(
        &self,
        expected: &SessionProtectedUnionRow,
        completing: Option<&WriterFoldPlan>,
        token_object_id: [u8; 16],
        token_seq: u64,
        roots: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        let expected_roots: Vec<u8> = expected.roots.iter().flatten().copied().collect();
        let mut roots = roots.to_vec();
        roots.sort_unstable();
        roots.dedup();
        let roots_wire: Vec<u8> = roots.iter().flatten().copied().collect();
        self.with_conn_fenced(|conn| {
            let stored = conn.query_row(
                "SELECT token_object_id,token_seq,roots FROM session_protected_unions WHERE session_ref=?1",
                params![expected.session_ref],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u64>(1)?, row.get::<_, Vec<u8>>(2)?)),
            ).optional()?;
            if stored != Some((expected.token_object_id.to_vec(), expected.token_seq, expected_roots.clone())) {
                return Err(store_conflict("confirmed protected union snapshot changed"));
            }
            let pending: Option<(Option<Vec<u8>>, bool)> = conn.query_row(
                "SELECT pending_fold,cas_sent FROM writer_fold_state WHERE session_ref=?1",
                params![expected.session_ref],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?;
            if let Some((Some(bytes), sent)) = pending {
                let StoredWriterFold::Plan(plan) = serde_json::from_slice(&bytes)
                    .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))?;
                if completing != Some(&plan) {
                    return Err(store_conflict(if sent {
                        "confirmed protected union has another sent pending fold"
                    } else {
                        "confirmed protected union pending plan changed"
                    }));
                }
                if plan.token_seq != token_seq || !plan.objects.iter().any(|object| object.object_type == 4 && object.object_id == token_object_id) {
                    return Err(store_conflict("confirmed protected union token differs from plan"));
                }
                if plan.objects.iter().any(|object| object.object_id == expected.token_object_id) {
                    return Err(store_conflict("confirmed protected union is referenced by pending plan"));
                }
            } else if completing.is_some() {
                return Err(store_conflict("confirmed protected union has no completing plan"));
            }
            if expected.token_seq < token_seq || expected.token_object_id == token_object_id {
                return Err(store_conflict("confirmed protected union is not an orphaned binding"));
            }
            let confirmed: u64 = conn.query_row(
                "SELECT MAX(seq) FROM (
                   SELECT token_seq AS seq FROM session_roots WHERE session_ref=?1
                   UNION ALL SELECT completed_token_seq FROM writer_fold_watermarks WHERE session_ref=?1
                   UNION ALL SELECT 0)",
                params![expected.session_ref],
                |row| row.get(0),
            )?;
            if confirmed > token_seq || confirmed >= expected.token_seq {
                return Err(store_conflict("confirmed protected union would overwrite confirmed binding"));
            }
            let changed = conn.execute(
                "UPDATE session_protected_unions SET token_object_id=?2,token_seq=?3,roots=?4
                 WHERE session_ref=?1 AND token_object_id=?5 AND token_seq=?6 AND roots=?7",
                params![expected.session_ref, token_object_id, sql_u64(token_seq)?, roots_wire,
                    expected.token_object_id, sql_u64(expected.token_seq)?, expected_roots],
            )?;
            if changed != 1 {
                return Err(store_conflict("confirmed protected union snapshot changed"));
            }
            Ok(())
        })
    }

    pub fn session_protected_union(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<SessionProtectedUnionRow>, EngramStoreError> {
        let raw = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT token_object_id,token_seq,roots FROM session_protected_unions WHERE session_ref=?1",
                params![session_ref],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()
        })?;
        raw.map(|(token_object_id, token_seq, roots_wire)| {
            if roots_wire.len() % 16 != 0 {
                return Err(EngramStoreError::InvalidData(
                    "session protected roots length must be a multiple of 16".into(),
                ));
            }
            let roots = roots_wire
                .as_chunks::<16>()
                .0
                .iter()
                .map(|root| {
                    let mut value = [0u8; 16];
                    value.copy_from_slice(root);
                    value
                })
                .collect();
            Ok(SessionProtectedUnionRow {
                session_ref,
                token_object_id: fixed_bytes(token_object_id, "session protected union object")?,
                token_seq: u64::try_from(token_seq).map_err(|_| {
                    EngramStoreError::InvalidData(
                        "session protected token sequence is negative".into(),
                    )
                })?,
                roots,
            })
        })
        .transpose()
    }

    pub fn put_pending_tail_claim(
        &self,
        claim: &PendingTailClaimRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "INSERT INTO pending_tail_claims(session_ref,claim_seq,first_seq,last_seq,object_id,wire_len,wire_b3,account_generation,key_epoch)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   claim_seq=excluded.claim_seq,first_seq=excluded.first_seq,last_seq=excluded.last_seq,
                   object_id=excluded.object_id,wire_len=excluded.wire_len,wire_b3=excluded.wire_b3,
                    account_generation=excluded.account_generation,key_epoch=excluded.key_epoch
                  WHERE claim_seq=excluded.claim_seq AND first_seq=excluded.first_seq AND last_seq=excluded.last_seq
                    AND object_id=excluded.object_id AND wire_len=excluded.wire_len AND wire_b3=excluded.wire_b3
                    AND account_generation=excluded.account_generation AND key_epoch=excluded.key_epoch",
                params![
                    claim.session_ref,
                    sql_u64(claim.claim_seq)?,
                    sql_u64(claim.first_seq)?,
                    sql_u64(claim.last_seq)?,
                    claim.object_id,
                    sql_u64(claim.wire_len)?,
                    claim.wire_b3,
                    sql_u64(claim.account_generation)?,
                    sql_u64(claim.key_epoch)?,
                ],
            )?;
            if changed != 1 { return Err(store_conflict("pending tail claim is immutable")); }
            Ok(())
        })?;
        Ok(())
    }

    pub fn pending_tail_claim(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<PendingTailClaimRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT claim_seq,first_seq,last_seq,object_id,wire_len,wire_b3,account_generation,key_epoch
                     FROM pending_tail_claims WHERE session_ref=?1",
                    params![session_ref],
                    |row| {
                        Ok(PendingTailClaimRow {
                            session_ref,
                            claim_seq: row.get::<_, i64>(0)? as u64,
                            first_seq: row.get::<_, i64>(1)? as u64,
                            last_seq: row.get::<_, i64>(2)? as u64,
                            object_id: fixed_bytes(row.get(3)?, "pending tail object id")?,
                            wire_len: row.get::<_, i64>(4)? as u64,
                            wire_b3: fixed_bytes(row.get(5)?, "pending tail digest")?,
                            account_generation: row.get::<_, i64>(6)? as u64,
                            key_epoch: row.get::<_, i64>(7)? as u64,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn clear_pending_tail_claim(&self, session_ref: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM pending_tail_claims WHERE session_ref=?1",
                params![session_ref],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The writer's fold-recovery journal: the exact publication bytes and the
    /// claims awaiting settlement. It outlives the pending plan's WAL pruning,
    /// and its contents are the module's to encode.
    pub fn put_writer_fold_recovery_journal(
        &self,
        session_ref: [u8; 16],
        journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session_ref), |conn| {
            conn.execute(
                "INSERT INTO writer_fold_state(session_ref,fold_recovery_journal)
                 VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   fold_recovery_journal=excluded.fold_recovery_journal",
                params![session_ref, journal],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn writer_fold_recovery_journal(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT fold_recovery_journal FROM writer_fold_state WHERE session_ref=?1",
                    params![session_ref],
                    |row| row.get(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    fn load_pending_fold(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<StoredWriterFold>, EngramStoreError> {
        let bytes: Option<Vec<u8>> = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1",
                params![session_ref],
                |row| row.get(0),
            )
            .optional()
            .map(|value| value.flatten())
        })?;
        bytes
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|e| EngramStoreError::InvalidData(e.to_string()))
            })
            .transpose()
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
            retention::check_plan_mirror(conn, session_ref, plan)?;
            put_fold_bytes(conn, session_ref, &bytes)?;
            let mut insert = conn.prepare("INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)
                ON CONFLICT(session_ref,seq) DO UPDATE SET bytes=excluded.bytes WHERE bytes=excluded.bytes")?;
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

    pub fn pending_writer_fold_plan(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<WriterFoldPlan>, EngramStoreError> {
        match self.load_pending_fold(session_ref)? {
            Some(StoredWriterFold::Plan(plan)) => Ok(Some(plan)),
            None => Ok(None),
        }
    }

    /// The caller must first find this plan's header in the session's signed
    /// history, proving that its token was published. The hash is checked
    /// against the saved plan so delayed recovery cannot complete a newer plan.
    /// Coverage, retention, completion, and pruning share one transaction.
    pub fn complete_writer_fold_plan(
        &self,
        session_ref: [u8; 16],
        token_header_hash: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session_ref), |conn| {
            let bytes: Option<Vec<u8>> = conn.query_row("SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1", params![session_ref], |row| row.get(0)).optional()?.flatten();
            let Some(bytes) = bytes else {
                let completed: Option<Vec<u8>> = conn.query_row("SELECT completed_header_hash FROM writer_fold_watermarks WHERE session_ref=?1", params![session_ref], |row| row.get(0)).optional()?;
                return if completed.as_deref() == Some(token_header_hash.as_slice()) { Ok(()) } else { Err(store_conflict("no matching fold plan")) };
            };
            let stored: StoredWriterFold = serde_json::from_slice(&bytes).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))?;
            let StoredWriterFold::Plan(plan) = stored;
            if plan.token_header_hash != token_header_hash { return Err(store_conflict("fold header hash mismatch")); }
            let (covered_through, retention_floor) = if plan.kind == WriterFoldKind::Compaction {
                conn.query_row("SELECT covered_through,retention_floor FROM writer_fold_watermarks WHERE session_ref=?1",params![session_ref],|r|Ok((r.get::<_,i64>(0)? as u64,r.get::<_,i64>(1)? as u64))).optional()?.unwrap_or((plan.covered_through,plan.retention_floor))
            } else { (plan.last_seq,plan.retention_floor) };
            let changed = conn.execute(
                "INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(session_ref) DO UPDATE SET covered_through=excluded.covered_through,retention_floor=excluded.retention_floor,completed_token_seq=excluded.completed_token_seq,completed_header_hash=excluded.completed_header_hash
                 WHERE excluded.covered_through >= covered_through AND excluded.retention_floor >= retention_floor AND excluded.completed_token_seq > completed_token_seq",
                params![session_ref, sql_u64(covered_through)?, sql_u64(retention_floor)?, sql_u64(plan.token_seq)?, token_header_hash],
            )?;
            if changed != 1 { return Err(store_conflict("fold watermarks would regress")); }
            conn.execute("INSERT INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET uploaded_through=MAX(uploaded_through,excluded.uploaded_through)", params![session_ref, sql_u64(plan.last_seq)?])?;
            if let Some(state) = &plan.confirmed_state { retention::write_confirmed_state(conn, session_ref, state)?; }
            if plan.kind == WriterFoldKind::Compaction {
                conn.execute("UPDATE writer_fold_state SET pending_fold=NULL,cas_sent=0,barrier_count=barrier_count+1,compaction_cursor=?2 WHERE session_ref=?1", params![session_ref,plan.next_compaction_seq.map(sql_u64).transpose()?])?;
            } else {
                conn.execute("DELETE FROM session_wal_records WHERE session_ref=?1 AND seq < ?2", params![session_ref, sql_u64(plan.retention_floor)?])?;
                conn.execute("UPDATE writer_fold_state SET pending_fold=NULL,cas_sent=0,barrier_count=0,tail_bytes=0 WHERE session_ref=?1", params![session_ref])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Discard an unpublished plan without removing completed tails or WAL
    /// records. The hash prevents discarding a different retry's pending plan.
    pub fn discard_writer_fold_plan(
        &self,
        session_ref: [u8; 16],
        token_header_hash: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let bytes: Vec<u8> = conn.query_row(
                "SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1",
                params![session_ref],
                |row| row.get(0),
            )?;
            let stored: StoredWriterFold = serde_json::from_slice(&bytes).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e))
            })?;
            let StoredWriterFold::Plan(plan) = stored;
            if plan.token_header_hash != token_header_hash {
                return Err(store_conflict("fold header hash mismatch"));
            }
            conn.execute(
                "UPDATE writer_fold_state SET pending_fold=NULL,cas_sent=0 WHERE session_ref=?1",
                params![session_ref],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Retire an expired, uncommitted v3 fold and record its delayed replan
    /// atomically. The caller has read the cloud head and proved non-commitment.
    /// Retained WAL and fallback input outlive the discarded object bindings.
    pub fn replan_expired_session_fold_v3(
        &self,
        session: [u8; 16],
        expected: &WriterFoldPlan,
        journal: &[u8],
        retry_at: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let pending: Vec<u8> = conn.query_row("SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1", params![session], |r| r.get(0))?;
            let StoredWriterFold::Plan(plan) = serde_json::from_slice(&pending).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))?;
            if plan != *expected { return Err(store_conflict("expired fold changed during replan")); }
            for object in &plan.objects {
                conn.execute("DELETE FROM session_upload_receipts_v3 WHERE session_ref=?1 AND object_id=?2", params![session, object.object_id])?;
            }
            conn.execute("DELETE FROM session_cas_intents_v3 WHERE session_ref=?1", params![session])?;
            conn.execute("UPDATE writer_fold_state SET pending_fold=NULL,cas_sent=0,fold_recovery_journal=?2 WHERE session_ref=?1", params![session,journal])?;
            conn.execute("INSERT INTO session_writer_schedule VALUES(?1,?2,250) ON CONFLICT(session_ref) DO UPDATE SET retry_at_unix_ms=excluded.retry_at_unix_ms,debounce_ms=250",params![session,sql_u64(retry_at)?])?;
            Ok(())
        })
    }

    /// Prepare a fresh session publication after the cloud refused a token
    /// update outright (nothing committed). The caller has already checked
    /// the cloud's confirmed head and that the refused fold plan is not in
    /// that head's signed history. This drops only what the refused attempt
    /// had bound but never committed: completed tail uploads and pending
    /// claims beyond the confirmed sequence, and the pending fold plan. The
    /// WAL, fallback bytes and both durable sequence watermarks stay.
    pub fn prepare_writer_root_rebuild(
        &self,
        session_ref: [u8; 16],
        confirmed_through: u64,
        pending_header: Option<[u8; 32]>,
        journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session_ref), |conn| {
            let uploaded: Option<i64> = conn.query_row("SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1", params![session_ref], |row| row.get(0)).optional()?;
            if uploaded.is_some_and(|at| at as u64 > confirmed_through) {
                return Err(store_conflict("confirmed session head regressed"));
            }
            let pending: Option<Vec<u8>> = conn.query_row("SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1", params![session_ref], |row| row.get(0)).optional()?.flatten();
            let plan = pending.map(|bytes| {
                serde_json::from_slice::<StoredWriterFold>(&bytes).map(|StoredWriterFold::Plan(plan)| plan)
                    .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))
            }).transpose()?;
            if plan.as_ref().map(|plan| plan.token_header_hash) != pending_header { return Err(store_conflict("pending fold changed during root recovery")); }
            if let Some(plan) = &plan {
                let union: Option<(Vec<u8>, u64)> = conn.query_row("SELECT token_object_id,token_seq FROM session_protected_unions WHERE session_ref=?1", params![session_ref], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
                // A pending fold now keeps its planned union outside this table.
                // Preserve an older confirmed binding while rebuilding; only a
                // legacy speculative binding at the refused sequence needs removal.
                if let Some(stored) = union.filter(|(_, seq)| *seq >= plan.token_seq) {
                    // Token objects carry wire tag 4 in the envelope header.
                    // The number is used directly so this store crate does not
                    // depend on the envelope implementation.
                    let token = plan.objects.iter().find(|object| object.object_type == 4).ok_or_else(|| store_conflict("root_rebuild_pending_token_missing"))?;
                    if stored != (token.object_id.to_vec(), plan.token_seq) { return Err(store_conflict("root_rebuild_union_binding_mismatch")); }
                    // Older writers saved this token's protected union before
                    // asking the cloud to commit its head. The
                    // caller verified that the token never committed. Removing
                    // only its matching union lets a fresh token reuse the next
                    // sequence without relaxing other callers' binding checks.
                    conn.execute("DELETE FROM session_protected_unions WHERE session_ref=?1", params![session_ref])?;
                }
            }
            let tails = {
                let mut statement = conn.prepare("SELECT binding FROM completed_tail_uploads WHERE session_ref=?1")?;
                let tails = statement.query_map(params![session_ref], |row| {
                    let bytes: Vec<u8> = row.get(0)?;
                    serde_json::from_slice::<CompletedTailUploadRow>(&bytes).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))
                })?.collect::<Result<Vec<_>, _>>()?;
                tails
            };
            for tail in tails {
                if tail.claim.last_seq > confirmed_through {
                    conn.execute("DELETE FROM completed_tail_uploads WHERE session_ref=?1 AND object_id=?2", params![session_ref, tail.claim.object_id])?;
                }
            }
            conn.execute("DELETE FROM pending_tail_claims WHERE session_ref=?1 AND last_seq>?2", params![session_ref, sql_u64(confirmed_through)?])?;
            // `journal` is engram-module's fold-recovery journal with its
            // root_rebuild_pending marker set. Write it in the same transaction
            // that drops the refused plan, so a restart can neither resume that
            // plan nor forget that its one rebuild was already used.
            conn.execute("INSERT INTO writer_fold_state(session_ref,fold_recovery_journal) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET pending_fold=NULL,fold_recovery_journal=excluded.fold_recovery_journal", params![session_ref, journal])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn writer_fold_watermarks(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<WriterFoldWatermarks>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            conn.query_row("SELECT covered_through,retention_floor,completed_token_seq,completed_header_hash FROM writer_fold_watermarks WHERE session_ref=?1", params![session_ref], |row| Ok(WriterFoldWatermarks {
                covered_through: row.get::<_, i64>(0)? as u64,
                retention_floor: row.get::<_, i64>(1)? as u64,
                completed_token_seq: row.get::<_, i64>(2)? as u64,
                completed_header_hash: fixed_bytes(row.get(3)?, "completed header hash")?,
            })).optional()
        }).map_err(Into::into)
    }

    /// Save the uploaded tail's id, sequence range, wire and raw digests,
    /// lengths, epoch, and generation while clearing its matching pending
    /// claim. Recovery can reuse that exact object even after a key rotation.
    pub fn complete_tail_upload(
        &self,
        tail: &CompletedTailUploadRow,
    ) -> Result<(), EngramStoreError> {
        self.complete_tail_upload_v3(tail, None)
    }

    pub fn complete_tail_upload_v3(
        &self,
        tail: &CompletedTailUploadRow,
        receipt: Option<&engram_core::cloud::v3::session::Uploaded>,
    ) -> Result<(), EngramStoreError> {
        let bytes =
            serde_json::to_vec(tail).map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.with_session_change(Some(tail.claim.session_ref), |conn| {
            if let Some(receipt) = receipt {
                if receipt.object_id.0 != tail.claim.object_id { return Err(store_conflict("receipt names a different tail")); }
                insert_session_receipt_v3(conn, tail.claim.session_ref, receipt)?;
            }
            let existing: Option<Vec<u8>> = conn.query_row("SELECT binding FROM completed_tail_uploads WHERE session_ref=?1 AND object_id=?2", params![tail.claim.session_ref, tail.claim.object_id], |row| row.get(0)).optional()?;
            if let Some(existing) = existing {
                return if existing == bytes { Ok(()) } else { Err(store_conflict("completed tail binding conflict")) };
            }
            let claim = &tail.claim;
            let changed = conn.execute(
                "DELETE FROM pending_tail_claims WHERE session_ref=?1 AND claim_seq=?2 AND first_seq=?3 AND last_seq=?4 AND object_id=?5 AND wire_len=?6 AND wire_b3=?7 AND account_generation=?8 AND key_epoch=?9",
                params![claim.session_ref, sql_u64(claim.claim_seq)?, sql_u64(claim.first_seq)?, sql_u64(claim.last_seq)?, claim.object_id, sql_u64(claim.wire_len)?, claim.wire_b3, sql_u64(claim.account_generation)?, sql_u64(claim.key_epoch)?],
            )?;
            if changed != 1 { return Err(store_conflict("completed tail has no matching pending claim")); }
            conn.execute("INSERT INTO completed_tail_uploads(session_ref,object_id,binding) VALUES(?1,?2,?3)", params![claim.session_ref, claim.object_id, bytes])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_session_upload_receipt_v3(
        &self,
        session: [u8; 16],
        proof: &engram_core::cloud::v3::session::Uploaded,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| insert_session_receipt_v3(conn, session, proof))
    }

    pub fn session_upload_receipts_v3(
        &self,
        session: [u8; 16],
    ) -> Result<Vec<engram_core::cloud::v3::session::Uploaded>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut statement = conn.prepare("SELECT batch_id,object_id,receipt FROM session_upload_receipts_v3 WHERE session_ref=?1 ORDER BY batch_id,object_id")?;
            let receipts = statement.query_map(params![session], |row| Ok(engram_core::cloud::v3::session::Uploaded {
                batch_id:engram_core::cloud::v3::session::Hex(fixed_bytes(row.get::<_, Vec<u8>>(0)?, "invalid batch id")?),
                object_id:engram_core::cloud::v3::session::Hex(fixed_bytes(row.get::<_, Vec<u8>>(1)?, "invalid object id")?),
                receipt:engram_core::cloud::v3::session::Hex(fixed_bytes(row.get::<_, Vec<u8>>(2)?, "invalid receipt")?),
            }))?.collect();
            receipts
        }).map_err(Into::into)
    }

    pub fn session_written_at_v3(
        &self,
        session: [u8; 16],
    ) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT written_at_ms FROM session_activity_v3 WHERE session_ref=?1",
                    params![session],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
            })
            .map(|v| v.map(|n| n as u64))
            .map_err(Into::into)
    }

    pub fn clear_session_authority_v3(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| clear_session_authority_v3_rows(conn, Some(session)))
    }

    /// Run the daemon half of the backup wipe after the cloud wipe completes
    /// (`wipe_backup_plane_rows`). Migration 58 runs the same wipe once at
    /// open; this entry point keeps an account wiped again later consistent.
    pub fn wipe_backup_plane(&self) -> Result<(), EngramStoreError> {
        self.with_session_change(None, wipe_backup_plane_rows)
    }

    pub fn backup_wipe_journal(&self) -> Result<Option<BackupWipeJournal>, EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            conn.query_row("SELECT account_id,record_wire,phase,result_json FROM backup_wipe_journal WHERE id=1", [], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, String>(2)?, row.get::<_, Option<String>>(3)?))
            }).optional()
        })?;
        row.map(|(account_id, record_wire, phase, result_json)| {
            Ok(BackupWipeJournal {
                account_id: fixed_bytes(account_id, "backup wipe account")?,
                record_wire,
                phase,
                result_json,
            })
        })
        .transpose()
    }

    /// Save the exact signed record before any request can leave the daemon.
    /// Empty bytes record a join of an already-running wipe: its identity is
    /// bound after the cloud fence lifts, without sending another act.
    /// Only an explicit fresh request may replace a completed operation.
    pub fn prepare_backup_wipe(
        &self,
        account_id: [u8; 16],
        record_wire: &[u8],
        fresh: bool,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let phase = if record_wire.is_empty() { "joining" } else { "prepared" };
            let changed = conn.execute("INSERT INTO backup_wipe_journal(id,account_id,record_wire,phase) VALUES(1,?1,?2,?4) ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id,record_wire=excluded.record_wire,phase=excluded.phase,result_json=NULL WHERE ?3 AND backup_wipe_journal.phase='complete' AND backup_wipe_journal.account_id=excluded.account_id", params![account_id, record_wire, fresh, phase])?;
            if changed != 1 { return Err(store_conflict("backup_wipe_already_recorded")); }
            Ok(())
        })
    }

    /// Bind a join marker to the verified wipe on the now-readable chain.
    pub fn bind_joined_backup_wipe(
        &self,
        account_id: [u8; 16],
        record_wire: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute("UPDATE backup_wipe_journal SET record_wire=?1,phase='cloud_complete' WHERE id=1 AND account_id=?2 AND phase='joining'", params![record_wire, account_id])?;
            if changed != 1 { return Err(store_conflict("backup_wipe_journal_changed")); }
            Ok(())
        })
    }

    /// Advance only the saved act. Clearing local rows and recording that
    /// boundary share a transaction, so a restart never clears a new backup.
    pub fn advance_backup_wipe(
        &self,
        journal: &BackupWipeJournal,
        result: Option<&str>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(None, |conn| {
            let next = match journal.phase.as_str() {
                "prepared" if result.is_none() => "cloud_complete",
                "cloud_complete" if result.is_none() => "local_cleared",
                "local_cleared" if result.is_some() => "complete",
                _ => return Err(store_conflict("backup_wipe_invalid_phase")),
            };
            let changed = conn.execute("UPDATE backup_wipe_journal SET phase=?1,result_json=?2 WHERE id=1 AND account_id=?3 AND record_wire=?4 AND phase=?5", params![next,result,journal.account_id,journal.record_wire,journal.phase])?;
            if changed != 1 { return Err(store_conflict("backup_wipe_journal_changed")); }
            if next == "local_cleared" { wipe_backup_plane_rows(conn)?; }
            Ok(())
        })
    }

    /// Record the local half of a backup wipe as done WITHOUT clearing local
    /// rows, for an account where this device already published after the
    /// cloud wipe: those rows now describe that publication, not the wiped
    /// plane. Moves only `cloud_complete` to `local_cleared`.
    pub fn keep_local_after_backup_wipe(
        &self,
        journal: &BackupWipeJournal,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute("UPDATE backup_wipe_journal SET phase='local_cleared' WHERE id=1 AND account_id=?1 AND record_wire=?2 AND phase='cloud_complete'", params![journal.account_id, journal.record_wire])?;
            if changed != 1 { return Err(store_conflict("backup_wipe_journal_changed")); }
            Ok(())
        })
    }

    /// Adopt a backup wipe another device of this account ran: record its act
    /// as a completed wipe and clear the local backup and session plane
    /// (`wipe_backup_plane_rows`) in one transaction, as the wiping device's
    /// own clear does. Returns false, changing nothing, when this act is
    /// already recorded or this device's own wipe is unfinished (its op owns
    /// the local clear). Recording the act is what makes the clear happen once
    /// per wipe: a later look at the same chain finds it recorded.
    pub fn adopt_backup_wipe(
        &self,
        account_id: [u8; 16],
        record_wire: &[u8],
        result_json: &str,
    ) -> Result<bool, EngramStoreError> {
        if record_wire.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "an adopted backup wipe needs its signed act".into(),
            ));
        }
        self.with_session_change(None, |conn| {
            let changed = conn.execute("INSERT INTO backup_wipe_journal(id,account_id,record_wire,phase,result_json) VALUES(1,?1,?2,'complete',?3) ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id,record_wire=excluded.record_wire,phase='complete',result_json=excluded.result_json WHERE backup_wipe_journal.phase='complete' AND backup_wipe_journal.record_wire<>excluded.record_wire", params![account_id, record_wire, result_json])?;
            if changed == 1 {
                wipe_backup_plane_rows(conn)?;
            }
            Ok(changed == 1)
        })
    }

    /// Whether a backup wipe is recorded and not yet complete. Publication and
    /// session uploads wait while it is: a resumed wipe may still clear this
    /// device's local backup state, which would orphan anything uploaded now.
    pub fn backup_wipe_unfinished(&self) -> Result<bool, EngramStoreError> {
        Ok(self
            .backup_wipe_journal()?
            .is_some_and(|journal| journal.phase != "complete"))
    }

    pub fn put_session_cas_intent_v3(
        &self,
        session: [u8; 16],
        request: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute("INSERT INTO session_cas_intents_v3(session_ref,request) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET request=excluded.request WHERE request=excluded.request", params![session, request])?;
            if changed != 1 { return Err(store_conflict("a different session CAS intent is live")); }
            Ok(())
        })
    }

    pub fn session_cas_intent_v3(
        &self,
        session: [u8; 16],
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT request FROM session_cas_intents_v3 WHERE session_ref=?1",
                    params![session],
                    |row| row.get(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn clear_session_cas_intent_v3(
        &self,
        session: [u8; 16],
        expected: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM session_cas_intents_v3 WHERE session_ref=?1 AND request=?2",
                params![session, expected],
            )?;
            Ok(())
        })
    }

    /// Commit the exact cloud-confirmed checkpoint and retire its send intent
    /// together. A crash can see the pending send or its locally recorded checkpoint,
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
        let mut roots = roots.to_vec();
        roots.sort_unstable();
        roots.dedup();
        let roots: Vec<u8> = roots.into_iter().flatten().collect();
        self.with_session_change(Some(session), |conn| {
            let current: Option<Vec<u8>> = conn.query_row("SELECT request FROM session_cas_intents_v3 WHERE session_ref=?1", params![session], |row| row.get(0)).optional()?;
            if current.as_deref().is_some_and(|bytes| bytes != request) { return Err(store_conflict("session CAS intent changed")); }
            let changed = conn.execute("INSERT INTO session_protected_unions(session_ref,token_object_id,token_seq,roots) VALUES(?1,?2,?3,?4) ON CONFLICT(session_ref) DO UPDATE SET token_object_id=excluded.token_object_id,token_seq=excluded.token_seq,roots=excluded.roots WHERE excluded.token_seq>token_seq OR (excluded.token_seq=token_seq AND excluded.token_object_id=token_object_id AND excluded.roots=roots)", params![session,token,sql_u64(seq)?,roots])?;
            if changed != 1 { return Err(store_conflict("session protected union changed")); }
            conn.execute("INSERT INTO writer_fold_state(session_ref,fold_recovery_journal) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET fold_recovery_journal=excluded.fold_recovery_journal", params![session,journal])?;
            conn.execute("DELETE FROM session_cas_intents_v3 WHERE session_ref=?1 AND request=?2", params![session,request])?;
            Ok(())
        })
    }

    /// Discard only the refused CAS attempt and make its retry durable. Expired
    /// claims also invalidate unconfirmed uploads, which must be rebuilt from
    /// the session's retained local log (`session_wal`) rather than named again
    /// with an expired receipt.
    pub fn record_session_cas_refusal_v3(
        &self,
        session: [u8; 16],
        request: &[u8],
        token: [u8; 16],
        action: SessionCasRetryV3,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let current: Option<Vec<u8>> = conn.query_row("SELECT request FROM session_cas_intents_v3 WHERE session_ref=?1", params![session], |row| row.get(0)).optional()?;
            if current.as_deref() != Some(request) { return Err(store_conflict("CAS refusal no longer names the live intent")); }
            conn.execute("DELETE FROM session_cas_intents_v3 WHERE session_ref=?1 AND request=?2", params![session,request])?;
            if action == SessionCasRetryV3::FreshClaims {
                conn.execute("DELETE FROM session_upload_receipts_v3 WHERE session_ref=?1", params![session])?;
                let confirmed: i64 = conn.query_row("SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1", params![session], |row| row.get(0)).optional()?.unwrap_or(0);
                let tails = {
                    let mut statement = conn.prepare("SELECT binding FROM completed_tail_uploads WHERE session_ref=?1")?;
                    let tails = statement.query_map(params![session], |row| {
                        let bytes: Vec<u8> = row.get(0)?;
                        serde_json::from_slice::<CompletedTailUploadRow>(&bytes).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))
                    })?.collect::<Result<Vec<_>, _>>()?;
                    tails
                };
                for tail in tails {
                    if tail.claim.last_seq > confirmed as u64 {
                        conn.execute("DELETE FROM completed_tail_uploads WHERE session_ref=?1 AND object_id=?2", params![session,tail.claim.object_id])?;
                    }
                }
                conn.execute("DELETE FROM pending_tail_claims WHERE session_ref=?1 AND last_seq>?2", params![session,confirmed])?;
            } else {
                conn.execute("DELETE FROM session_upload_receipts_v3 WHERE session_ref=?1 AND object_id=?2", params![session,token])?;
            }
            conn.execute("INSERT INTO session_writer_schedule VALUES(?1,0,250) ON CONFLICT(session_ref) DO UPDATE SET retry_at_unix_ms=0,debounce_ms=250",params![session])?;
            Ok(())
        })
    }

    pub fn completed_tail_uploads(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Vec<CompletedTailUploadRow>, EngramStoreError> {
        let mut tails = self.inner.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT binding FROM completed_tail_uploads WHERE session_ref=?1")?;
            let rows = stmt
                .query_map(params![session_ref], |row| {
                    let bytes: Vec<u8> = row.get(0)?;
                    serde_json::from_slice::<CompletedTailUploadRow>(&bytes).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e))
                    })
                })?
                .collect::<Result<Vec<_>, _>>();
            rows
        })?;
        tails.sort_by_key(|tail| tail.claim.first_seq);
        Ok(tails)
    }

    /// The caller may remove a tail after publication covers its records, or
    /// after the account generation changes and forbids reusing its old claim.
    /// Merely discarding an unpublished plan must leave completed tails intact.
    pub fn clear_completed_tail_upload(
        &self,
        session_ref: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM completed_tail_uploads WHERE session_ref=?1 AND object_id=?2",
                params![session_ref, object_id],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- lifecycle ceremony state ---------------------------------------

    pub fn put_pending_enrollment(
        &self,
        row: &PendingEnrollmentRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let existing: Option<Vec<u8>> = conn
                .query_row("SELECT request_digest FROM pending_enrollment WHERE id = 1", [], |r| r.get(0))
                .optional()?;
            if existing.is_some() {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                    std::io::Error::other("an enrollment request is already active"),
                )));
            }
            conn.execute(
                "INSERT INTO pending_enrollment(id,account_id,request_digest,request_blob,ephemeral_secret,device_seed,created_at)
                 VALUES(1,?1,?2,?3,?4,?5,unixepoch())",
                params![row.account_id, row.request_digest, row.request_blob, row.ephemeral_secret, row.device_seed],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn pending_enrollment(&self) -> Result<Option<PendingEnrollmentRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let row = conn.query_row(
                "SELECT account_id,request_digest,request_blob,ephemeral_secret,device_seed FROM pending_enrollment WHERE id = 1",
                [],
                |r| Ok((
                    r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?,
                )),
            ).optional()?;
            row.map(|(account, digest, blob, ephemeral, device)| {
                fn fixed<const N: usize>(value: Vec<u8>, label: &str) -> Result<[u8; N], rusqlite::Error> {
                    value.try_into().map_err(|_| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(label))))
                }
                Ok(PendingEnrollmentRow {
                    account_id: fixed(account, "invalid pending account")?,
                    request_digest: fixed(digest, "invalid pending digest")?,
                    request_blob: blob,
                    ephemeral_secret: fixed(ephemeral, "invalid pending ephemeral secret")?,
                    device_seed: fixed(device, "invalid pending device seed")?,
                })
            }).transpose()
        }).map_err(Into::into)
    }

    pub fn clear_pending_enrollment(
        &self,
        request_digest: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM pending_enrollment WHERE request_digest = ?1",
                params![request_digest],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_enrollment_challenge(
        &self,
        row: &EnrollmentChallengeRow,
    ) -> Result<(), EngramStoreError> {
        let now = unix_now();
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM enrollment_challenges WHERE expires_at <= ?1",
                params![now],
            )?;
            conn.execute(
                "DELETE FROM enrollment_intents WHERE expires_at <= ?1",
                params![now],
            )?;
            let active: i64 =
                conn.query_row("SELECT COUNT(*) FROM enrollment_challenges", [], |r| {
                    r.get(0)
                })?;
            if active >= MAX_ACTIVE_ENROLLMENT_CHALLENGES {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                    std::io::Error::other("too many enrollment ceremonies are active"),
                )));
            }
            conn.execute(
                "INSERT INTO enrollment_challenges(
                    challenge_id,account_id,request_digest,request_blob,challenge_blob,
                    responder_ephemeral_secret,transcript_hash,responder_signing_public,
                    created_at,expires_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    row.challenge_id,
                    row.account_id,
                    row.request_digest,
                    row.request_blob,
                    row.challenge_blob,
                    row.responder_ephemeral_secret,
                    row.transcript_hash,
                    row.responder_signing_public,
                    row.created_at,
                    row.expires_at,
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn enrollment_challenge_for_request(
        &self,
        request_digest: [u8; 32],
    ) -> Result<Option<EnrollmentChallengeRow>, EngramStoreError> {
        let now = unix_now();
        let challenge_id = self
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT challenge_id FROM enrollment_challenges
                     WHERE request_digest=?1 AND expires_at > ?2
                     ORDER BY created_at DESC LIMIT 1",
                    params![request_digest, now],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
            })?
            .map(|value| fixed_bytes(value, "challenge id"))
            .transpose()?;
        challenge_id
            .map(|id| self.enrollment_challenge(id))
            .transpose()
            .map(|value| value.flatten())
    }

    pub fn enrollment_challenge(
        &self,
        challenge_id: [u8; 32],
    ) -> Result<Option<EnrollmentChallengeRow>, EngramStoreError> {
        let now = unix_now();
        self.inner
            .with_conn(|conn| {
                let row = conn
                    .query_row(
                        "SELECT challenge_id,account_id,request_digest,request_blob,challenge_blob,
                                responder_ephemeral_secret,transcript_hash,responder_signing_public,
                                created_at,expires_at
                         FROM enrollment_challenges
                         WHERE challenge_id=?1 AND expires_at > ?2",
                        params![challenge_id, now],
                        |r| {
                            Ok((
                                r.get::<_, Vec<u8>>(0)?,
                                r.get::<_, Vec<u8>>(1)?,
                                r.get::<_, Vec<u8>>(2)?,
                                r.get::<_, Vec<u8>>(3)?,
                                r.get::<_, Vec<u8>>(4)?,
                                r.get::<_, Vec<u8>>(5)?,
                                r.get::<_, Vec<u8>>(6)?,
                                r.get::<_, Vec<u8>>(7)?,
                                r.get::<_, i64>(8)?,
                                r.get::<_, i64>(9)?,
                            ))
                        },
                    )
                    .optional()?;
                row.map(
                    |(
                        challenge_id,
                        account_id,
                        request_digest,
                        request_blob,
                        challenge_blob,
                        responder_ephemeral_secret,
                        transcript_hash,
                        responder_signing_public,
                        created_at,
                        expires_at,
                    )| {
                        Ok(EnrollmentChallengeRow {
                            challenge_id: fixed_bytes(challenge_id, "challenge id")?,
                            account_id: fixed_bytes(account_id, "challenge account")?,
                            request_digest: fixed_bytes(
                                request_digest,
                                "challenge request digest",
                            )?,
                            request_blob,
                            challenge_blob,
                            responder_ephemeral_secret: fixed_bytes(
                                responder_ephemeral_secret,
                                "challenge ephemeral secret",
                            )?,
                            transcript_hash: fixed_bytes(transcript_hash, "challenge transcript")?,
                            responder_signing_public: fixed_bytes(
                                responder_signing_public,
                                "challenge responder key",
                            )?,
                            created_at,
                            expires_at,
                        })
                    },
                )
                .transpose()
            })
            .map_err(Into::into)
    }

    /// Persist one ceremony and consume its matching challenge atomically.
    /// Retries must preserve every intent field, not merely its signed record.
    pub fn put_enrollment_intent(&self, row: &EnrollmentIntentRow) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let values = params![row.challenge_id, row.account_id, row.request_digest, row.request_blob,
                row.challenge_blob, row.responder_ephemeral_secret, row.transcript_hash,
                row.responder_signing_public, row.initiator_signing_public, row.initiator_ephemeral_public,
                row.expected_head, sql_u64(row.expected_seq)?, row.new_pseudonym, row.record_wire,
                row.created_at, row.expires_at];
            let exists = conn.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE challenge_id=?1)", params![row.challenge_id], |r| r.get::<_, bool>(0))?;
            if exists {
                let identical = conn.query_row("SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE
                    challenge_id=?1 AND account_id=?2 AND request_digest=?3 AND request_blob=?4
                    AND challenge_blob=?5 AND responder_ephemeral_secret=?6 AND transcript_hash=?7
                    AND responder_signing_public=?8 AND initiator_signing_public=?9 AND initiator_ephemeral_public=?10
                    AND expected_head=?11 AND expected_seq=?12 AND new_pseudonym=?13 AND record_wire=?14
                    AND created_at=?15 AND expires_at=?16)", values, |r| r.get::<_, bool>(0))?;
                return if identical { Ok(()) } else { Err(store_conflict("enrollment intent ceremony changed")) };
            }
            let consumed = conn.execute("DELETE FROM enrollment_challenges WHERE challenge_id=?1
                AND account_id=?2 AND request_digest=?3 AND request_blob=?4 AND challenge_blob=?5
                AND responder_ephemeral_secret=?6 AND transcript_hash=?7 AND responder_signing_public=?8",
                params![row.challenge_id, row.account_id, row.request_digest, row.request_blob, row.challenge_blob,
                    row.responder_ephemeral_secret, row.transcript_hash, row.responder_signing_public])?;
            if consumed != 1 { return Err(store_conflict("enrollment challenge absent or ceremony changed")); }
            conn.execute("INSERT INTO enrollment_intents(challenge_id,account_id,request_digest,request_blob,
                challenge_blob,responder_ephemeral_secret,transcript_hash,responder_signing_public,
                initiator_signing_public,initiator_ephemeral_public,expected_head,expected_seq,new_pseudonym,
                record_wire,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)", values)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn enrollment_intent(
        &self,
        challenge_id: [u8; 32],
    ) -> Result<Option<EnrollmentIntentRow>, EngramStoreError> {
        let now = unix_now();
        self.inner
            .with_conn(|conn| {
                let row = conn
                    .query_row(
                        "SELECT challenge_id,account_id,request_digest,request_blob,challenge_blob,
                                responder_ephemeral_secret,transcript_hash,responder_signing_public,
                                initiator_signing_public,initiator_ephemeral_public,expected_head,
                                expected_seq,new_pseudonym,record_wire,created_at,expires_at
                         FROM enrollment_intents
                         WHERE challenge_id=?1 AND expires_at > ?2",
                        params![challenge_id, now],
                        |r| {
                            Ok((
                                r.get::<_, Vec<u8>>(0)?,
                                r.get::<_, Vec<u8>>(1)?,
                                r.get::<_, Vec<u8>>(2)?,
                                r.get::<_, Vec<u8>>(3)?,
                                r.get::<_, Vec<u8>>(4)?,
                                r.get::<_, Vec<u8>>(5)?,
                                r.get::<_, Vec<u8>>(6)?,
                                r.get::<_, Vec<u8>>(7)?,
                                r.get::<_, Vec<u8>>(8)?,
                                r.get::<_, Vec<u8>>(9)?,
                                r.get::<_, Vec<u8>>(10)?,
                                r.get::<_, i64>(11)?,
                                r.get::<_, Vec<u8>>(12)?,
                                r.get::<_, Vec<u8>>(13)?,
                                r.get::<_, i64>(14)?,
                                r.get::<_, i64>(15)?,
                            ))
                        },
                    )
                    .optional()?;
                row.map(
                    |(
                        challenge_id,
                        account_id,
                        request_digest,
                        request_blob,
                        challenge_blob,
                        responder_ephemeral_secret,
                        transcript_hash,
                        responder_signing_public,
                        initiator_signing_public,
                        initiator_ephemeral_public,
                        expected_head,
                        expected_seq,
                        new_pseudonym,
                        record_wire,
                        created_at,
                        expires_at,
                    )| {
                        Ok(EnrollmentIntentRow {
                            challenge_id: fixed_bytes(challenge_id, "intent challenge id")?,
                            account_id: fixed_bytes(account_id, "intent account")?,
                            request_digest: fixed_bytes(request_digest, "intent request digest")?,
                            request_blob,
                            challenge_blob,
                            responder_ephemeral_secret: fixed_bytes(
                                responder_ephemeral_secret,
                                "intent ephemeral secret",
                            )?,
                            transcript_hash: fixed_bytes(transcript_hash, "intent transcript")?,
                            responder_signing_public: fixed_bytes(
                                responder_signing_public,
                                "intent responder key",
                            )?,
                            initiator_signing_public: fixed_bytes(
                                initiator_signing_public,
                                "intent initiator key",
                            )?,
                            initiator_ephemeral_public: fixed_bytes(
                                initiator_ephemeral_public,
                                "intent initiator ephemeral",
                            )?,
                            expected_head: fixed_bytes(expected_head, "intent expected head")?,
                            expected_seq: expected_seq as u64,
                            new_pseudonym: fixed_bytes(new_pseudonym, "intent pseudonym")?,
                            record_wire,
                            created_at,
                            expires_at,
                        })
                    },
                )
                .transpose()
            })
            .map_err(Into::into)
    }

    pub fn mark_cloud_purged(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO cloud_state(id,purged) VALUES(1,1) ON CONFLICT(id) DO UPDATE SET purged=1", [])?;
            conn.execute("DELETE FROM publication_upload_receipts", [])?;
            conn.execute("DELETE FROM publication_sources", [])?;
            conn.execute("DELETE FROM backup_wipe_journal", [])?;
            conn.execute("DELETE FROM session_upload_receipts_v3", [])?;
            conn.execute("DELETE FROM session_activity_v3", [])?;
            conn.execute("DELETE FROM session_cas_intents_v3", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn cloud_purged(&self) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row("SELECT purged FROM cloud_state WHERE id = 1", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()?
                    .unwrap_or(0)
                    != 0)
            })
            .map_err(Into::into)
    }

    /// Remove every row whose meaning is bound to the enrolled account.
    ///
    /// A fresh genesis must not inherit sequence numbers, ciphertext caches,
    /// ceremony witnesses, session state, or GC progress from the purged account.
    /// The fenced transaction keeps the old account state intact unless every
    /// table is cleared and the generation allocator is reset together.
    /// Forget every row that belongs to the account this device was enrolled
    /// to, keeping only what belongs to the DEVICE or to the store itself.
    ///
    /// The table list is derived from `sqlite_master` rather than written out
    /// here. A hand-written list is checked against nothing: migration 36
    /// dropped six tables and left their names in this function, so unenroll
    /// failed outright with `no such table: gc_plan_wal` -- and the opposite
    /// error is worse, because a table added later would simply never be
    /// cleared and account state would survive an unenrolment silently.
    /// Deriving the list inverts that failure direction: a new table is
    /// forgotten by default, which is what unenroll means, and anything that
    /// must survive has to satisfy `STORE_OWNED_TABLE_PREFIX` explicitly.
    pub fn clear_for_unenroll(&self) -> Result<(), EngramStoreError> {
        self.with_session_change(None, |conn| {
            let generation: i64 = conn.query_row(
                "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
                [],
                |row| row.get(0),
            )?;
            let next_generation = generation.checked_add(1)
                .ok_or_else(|| store_conflict("enrollment_generation_exhausted"))?;
            let mut tables = Vec::new();
            {
                let mut statement = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' \
                     AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )?;
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    tables.push(row.get::<_, String>(0)?);
                }
            }
            for table in tables {
                if table.starts_with(STORE_OWNED_TABLE_PREFIX) {
                    continue;
                }
                conn.execute(&format!("DELETE FROM \"{table}\""), [])?;
            }
            // The generation allocator is a floor rather than a row set: a
            // fresh enrolment starts a new account at sequence 1, and leaving
            // the previous account's high-water mark behind would make the
            // first generation's signed identity depend on a history the new
            // account does not have.
            conn.execute(
                &format!(
                    "INSERT INTO {UNENROLL_FLOORED_TABLE}(id,reserved_through,enrollment_generation) VALUES(1,0,?1)
                     ON CONFLICT(id) DO UPDATE SET reserved_through=0,enrollment_generation=excluded.enrollment_generation"
                ),
                params![next_generation],
            )?;
            conn.execute("DELETE FROM sqlite_sequence WHERE name='generations'", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_pending_purge(&self, row: PendingPurge) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO pending_purge(id,account_id,state,updated_at)
                 VALUES(1,?1,'DISPATCHED',unixepoch())",
                params![row.account_id],
            )?;
            Ok(())
        })?;
        match self.pending_purge()? {
            Some(existing) if existing == row => Ok(()),
            Some(_) => Err(EngramStoreError::InvalidData(
                "pending purge is already bound to another account".into(),
            )),
            None => Err(EngramStoreError::InvalidData(
                "pending purge insert disappeared".into(),
            )),
        }
    }

    pub fn pending_purge(&self) -> Result<Option<PendingPurge>, EngramStoreError> {
        let account_id = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT account_id FROM pending_purge WHERE id=1 AND state='DISPATCHED'",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
        })?;
        account_id
            .map(|account_id| {
                Ok(PendingPurge {
                    account_id: fixed_bytes(account_id, "pending purge account")?,
                })
            })
            .transpose()
    }

    pub fn complete_pending_purge(&self, account_id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let pending = conn
                .query_row(
                    "SELECT account_id FROM pending_purge WHERE id=1 AND state='DISPATCHED'",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            if pending.as_deref() != Some(account_id.as_slice()) {
                return Err(store_conflict("pending purge account changed"));
            }
            conn.execute(
                "INSERT INTO cloud_state(id,purged) VALUES(1,1)
                 ON CONFLICT(id) DO UPDATE SET purged=1",
                [],
            )?;
            conn.execute("DELETE FROM pending_purge WHERE id=1", [])?;
            conn.execute("DELETE FROM backup_wipe_journal", [])?;
            // Cut rows, their container index and the handed-off latches all
            // describe coordination with the cloud: manifests, abort receipts,
            // and leases moved to another device. A completed purge deleted
            // every one of those, so a surviving latch would refuse local
            // admits forever and a surviving coverage or movement job would
            // chase a cut that no longer exists. Deleting the rows abandons
            // such a job: each cut mutation reloads its row and stops with
            // not_found once the row is gone. The session WAL and its record
            // index stay, because they are this device's own data and remain
            // readable in local-only mode.
            for table in CUT_COORDINATION_TABLES {
                conn.execute(&format!("DELETE FROM {table}"), [])?;
            }
            conn.execute("DELETE FROM session_upload_receipts_v3", [])?;
            conn.execute("DELETE FROM session_activity_v3", [])?;
            conn.execute("DELETE FROM session_cas_intents_v3", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_rotation_wal(&self, row: &RotationWalRow) -> Result<(), EngramStoreError> {
        let new_epoch = i64::from(row.new_epoch);
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO rotation_wal
                 (id,derivation_seed,new_epoch,control_record,state,updated_at)
                 VALUES(1,?1,?2,?3,?4,unixepoch())",
                params![
                    row.derivation_seed,
                    new_epoch,
                    row.control_record,
                    row.state.as_str(),
                ],
            )?;
            Ok(())
        })?;
        match self.rotation_wal()? {
            Some(existing) if existing == *row => Ok(()),
            Some(_) => Err(EngramStoreError::InvalidData(
                "rotation WAL is already bound to different material or state".into(),
            )),
            None => Err(EngramStoreError::InvalidData(
                "rotation WAL insert disappeared".into(),
            )),
        }
    }

    pub fn rotation_wal(&self) -> Result<Option<RotationWalRow>, EngramStoreError> {
        let raw = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT derivation_seed,new_epoch,control_record,state
                 FROM rotation_wal WHERE id=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
        })?;
        raw.map(|(derivation_seed, new_epoch, control_record, state)| {
            let new_epoch = u32::try_from(new_epoch)
                .map_err(|_| EngramStoreError::InvalidData("invalid rotation WAL epoch".into()))?;
            let state = RotationWalState::parse(&state).ok_or_else(|| {
                EngramStoreError::InvalidData("invalid rotation WAL state".into())
            })?;
            Ok(RotationWalRow {
                derivation_seed: fixed_bytes(derivation_seed, "rotation derivation seed")?,
                new_epoch,
                control_record,
                state,
            })
        })
        .transpose()
    }

    pub fn advance_rotation_wal(
        &self,
        derivation_seed: [u8; 32],
        next: RotationWalState,
    ) -> Result<(), EngramStoreError> {
        // The update below compares both the seed and the observed state, so a
        // stale snapshot refuses instead of overwriting a concurrent transition.
        let current = self
            .rotation_wal()?
            .ok_or_else(|| EngramStoreError::InvalidData("rotation WAL row is absent".into()))?;
        if current.derivation_seed != derivation_seed {
            return Err(EngramStoreError::InvalidData(
                "rotation WAL seed changed".into(),
            ));
        }
        if current.state == next {
            return Ok(());
        }
        if !current.state.can_advance(next) {
            return Err(EngramStoreError::InvalidData(format!(
                "invalid rotation WAL transition {} -> {}",
                current.state.as_str(),
                next.as_str()
            )));
        }
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE rotation_wal SET state=?1,updated_at=unixepoch()
                 WHERE id=1 AND derivation_seed=?2 AND state=?3",
                params![next.as_str(), derivation_seed, current.state.as_str()],
            )?;
            if changed != 1 {
                return Err(store_conflict("rotation WAL changed during transition"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn clear_rotation_wal(&self, derivation_seed: [u8; 32]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "DELETE FROM rotation_wal WHERE id=1 AND derivation_seed=?1",
                params![derivation_seed],
            )?;
            if changed != 1 {
                return Err(store_conflict("rotation WAL seed changed or is absent"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_pending_recovery_confirm(
        &self,
        row: &PendingRecoveryConfirm,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO pending_recovery_confirm
                 (id,account_id,code_hash,key_epoch,derivation_seed,reset_record,rekey_record,created_at)
                 VALUES(1,?1,?2,?3,?4,?5,?6,unixepoch())
                 ON CONFLICT(id) DO UPDATE SET
                 account_id=excluded.account_id,code_hash=excluded.code_hash,
                 key_epoch=excluded.key_epoch,derivation_seed=excluded.derivation_seed,
                 reset_record=excluded.reset_record,rekey_record=excluded.rekey_record,
                 created_at=excluded.created_at",
                params![
                    row.account_id,
                    row.code_hash,
                    i64::from(row.key_epoch),
                    row.derivation_seed,
                    row.reset_record,
                    row.rekey_record,
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_pending_recovery_rekey_record(&self, record: &[u8]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let current = conn
                .query_row(
                    "SELECT rekey_record FROM pending_recovery_confirm WHERE id=1",
                    [],
                    |row| row.get::<_, Option<Vec<u8>>>(0),
                )
                .optional()?;
            match current {
                None => return Err(rusqlite::Error::QueryReturnedNoRows),
                Some(Some(stored)) if stored != record => {
                    return Err(store_conflict("recovery rekey record is immutable"))
                }
                Some(Some(_)) => return Ok(()),
                Some(None) => {}
            }
            conn.execute(
                "UPDATE pending_recovery_confirm SET rekey_record=?1 WHERE id=1",
                params![record],
            )?;
            let stored: Vec<u8> = conn.query_row(
                "SELECT rekey_record FROM pending_recovery_confirm WHERE id=1",
                [],
                |row| row.get(0),
            )?;
            if stored != record {
                return Err(store_conflict("recovery rekey record changed during write"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn pending_recovery_confirm(
        &self,
    ) -> Result<Option<PendingRecoveryConfirm>, EngramStoreError> {
        let raw = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT account_id,code_hash,key_epoch,derivation_seed,reset_record,rekey_record
                  FROM pending_recovery_confirm WHERE id=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                        row.get::<_, Option<Vec<u8>>>(5)?,
                    ))
                },
            )
            .optional()
        })?;
        raw.map(
            |(account_id, code_hash, key_epoch, derivation_seed, reset_record, rekey_record)| {
                let key_epoch = u32::try_from(key_epoch).map_err(|_| {
                    EngramStoreError::InvalidData("invalid recovery confirmation epoch".into())
                })?;
                Ok(PendingRecoveryConfirm {
                    account_id: fixed_bytes(account_id, "recovery confirmation account")?,
                    code_hash: fixed_bytes(code_hash, "recovery confirmation code hash")?,
                    key_epoch,
                    derivation_seed: derivation_seed
                        .map(|seed| fixed_bytes(seed, "recovery confirmation derivation seed"))
                        .transpose()?,
                    reset_record,
                    rekey_record,
                })
            },
        )
        .transpose()
    }

    pub fn clear_pending_recovery_confirm(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM pending_recovery_confirm WHERE id=1", [])?;
            Ok(())
        })?;
        Ok(())
    }

    /// Explicit recovery confirmation clears the dedicated exact-record witness.
    pub fn complete_recovery_confirmation(&self) -> Result<(), EngramStoreError> {
        self.clear_pending_recovery_confirm()
    }

    pub fn get_lease_state(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<LeaseRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    &format!("{LEASE_SELECT} WHERE session_ref = ?1"),
                    params![session_ref],
                    decode_lease_row,
                )
                .optional()
            })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn expect_offsets_wake<T>(
        store: &EngramStore,
        session: [u8; 16],
        path: &str,
        action: impl FnOnce() -> T,
    ) -> T {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let signal = std::sync::Arc::clone(&count);
        let _subscription = store.subscribe_session_changes(
            session,
            std::sync::Arc::new(move || {
                signal.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        let result = action();
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{path} must signal after committing"
        );
        result
    }

    #[test]
    fn offsets_signals_cover_admission_upload_checkpoint_fold_recovery_handoff_and_clears() {
        let (dir, s) = store();
        let session = [0xf1; 16];
        expect_offsets_wake(&s, session, "record append", || cut_fixture(&s, session));
        expect_offsets_wake(&s, session, "lease transition", || {
            lease_in(&s, session, LeaseState::Active)
        });
        let scoped = s.enrollment_scope().unwrap();
        expect_offsets_wake(&s, session, "door append through scoped handle", || {
            assert!(matches!(
                scoped
                    .append_session_door_record(
                        session,
                        "reserved:mc",
                        3,
                        1,
                        || true,
                        |offset| engram_core::session_index::encode_record_frame(
                            "reserved:mc",
                            offset,
                            b"d"
                        )
                        .map_err(|e| e.to_string())
                    )
                    .unwrap(),
                DoorAppend::Record(SessionRecordAppend::Appended { .. })
            ));
        });
        expect_offsets_wake(&s, session, "WAL import", || {
            s.append_session_wal(session, b"raw").unwrap();
        });
        expect_offsets_wake(&s, session, "stream ends import", || {
            s.import_session_stream_offsets(
                session,
                &std::collections::BTreeMap::from([("reserved:other".into(), 9)]),
            )
            .unwrap()
        });
        expect_offsets_wake(&s, session, "record index import", || {
            s.import_session_record(
                session,
                4,
                &engram_core::session_index::encode_record_frame("reserved:third", 0, b"z")
                    .unwrap(),
            )
            .unwrap()
        });
        expect_offsets_wake(&s, session, "coverage journal", || {
            s.put_writer_fold_recovery_journal(session, b"{}").unwrap()
        });
        let tail = sample_completed_tail(session);
        s.put_pending_tail_claim(&tail.claim).unwrap();
        expect_offsets_wake(&s, session, "confirmed tail upload", || {
            s.complete_tail_upload_v3(&tail, None).unwrap()
        });
        s.put_session_cas_intent_v3(session, b"checkpoint").unwrap();
        expect_offsets_wake(&s, session, "confirmed checkpoint CAS", || {
            s.complete_session_cas_v3(session, b"checkpoint", [5; 16], 1, &[[6; 16]], b"{}")
                .unwrap()
        });
        let previous = s.get_lease_state(session).unwrap().unwrap();
        let mut released = previous.clone();
        released.state = LeaseState::Inactive;
        expect_offsets_wake(&s, session, "confirmed move release", || {
            assert!(s.compare_lease_state(&previous, &released).unwrap())
        });

        let folded = [0xf2; 16];
        let plan = sample_fold_plan();
        s.put_writer_fold_plan(folded, &plan, &[]).unwrap();
        expect_offsets_wake(&s, folded, "expired fold replan", || {
            s.replan_expired_session_fold_v3(folded, &plan, b"{}", 300_000)
                .unwrap()
        });
        s.put_writer_fold_plan(folded, &plan, &[]).unwrap();
        expect_offsets_wake(&s, folded, "root recovery", || {
            s.prepare_writer_root_rebuild(folded, 0, Some(plan.token_header_hash), b"{}")
                .unwrap()
        });
        s.put_writer_fold_plan(folded, &plan, &[]).unwrap();
        expect_offsets_wake(&s, folded, "confirmed fold", || {
            s.complete_writer_fold_plan(folded, plan.token_header_hash)
                .unwrap()
        });

        let moved = [0xf3; 16];
        let item = cut_fixture(&s, moved);
        s.seal_session_cut([7; 16], &[item], [8; 16]).unwrap();
        s.resolve_session_cut([7; 16], CutState::Published, None)
            .unwrap();
        expect_offsets_wake(&s, moved, "cut handoff", || {
            s.start_cut_handoff([7; 16]).unwrap();
        });
        expect_offsets_wake(&s, session, "backup wipe", || {
            s.wipe_backup_plane().unwrap()
        });
        cut_fixture(&s, session);
        s.prepare_backup_wipe([1; 16], b"local act", false).unwrap();
        s.advance_backup_wipe(&s.backup_wipe_journal().unwrap().unwrap(), None)
            .unwrap();
        expect_offsets_wake(&s, session, "journaled backup wipe local clear", || {
            s.advance_backup_wipe(&s.backup_wipe_journal().unwrap().unwrap(), None)
                .unwrap();
        });
        s.advance_backup_wipe(&s.backup_wipe_journal().unwrap().unwrap(), Some("{}"))
            .unwrap();
        cut_fixture(&s, session);
        expect_offsets_wake(&s, session, "adopted backup wipe", || {
            assert!(s.adopt_backup_wipe([1; 16], b"foreign act", "{}").unwrap());
        });
        cut_fixture(&s, session);
        expect_offsets_wake(&s, session, "unenroll", || s.clear_for_unenroll().unwrap());
        drop((scoped, s));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn offsets_signals_never_fire_for_rollback_or_another_session() {
        let (dir, s) = store();
        let session = [0xf4; 16];
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let signal = std::sync::Arc::clone(&count);
        let _subscription = s.subscribe_session_changes(
            session,
            std::sync::Arc::new(move || {
                signal.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        s.inner.with_conn(|conn| conn.execute_batch("CREATE TRIGGER fail_offset BEFORE INSERT ON session_stream_offsets BEGIN SELECT RAISE(ABORT,'rollback'); END;")).unwrap();
        assert!(s
            .append_session_record(session, "reserved:mc", Some(0), 1, esr("reserved:mc", b"x"))
            .is_err());
        assert_eq!(s.session_wal_watermark(session).unwrap(), 0);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        s.inner
            .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_offset"))
            .unwrap();
        cut_fixture(&s, [0xf5; 16]);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn offsets_panicking_subscriber_cannot_fail_or_poison_a_committed_write() {
        let (dir, s) = store();
        let session = [0xf6; 16];
        let _subscription = s.subscribe_session_changes(
            session,
            std::sync::Arc::new(|| panic!("broken subscriber")),
        );
        expect_offsets_wake(&s, session, "commit with a panicking subscriber", || {
            cut_fixture(&s, session)
        });
        expect_offsets_wake(&s, session, "next commit after a subscriber panic", || {
            s.append_session_record(session, "reserved:mc", Some(3), 1, esr("reserved:mc", b"d"))
                .unwrap();
        });
        assert_eq!(s.session_stream_offsets(session).unwrap()["reserved:mc"], 4);
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }
    use cortexkit_store_types::{Isolation, StorageBackend};

    fn cut_fixture(s: &EngramStore, session: [u8; 16]) -> engram_core::cut::CutItem {
        s.append_session_record(
            session,
            "reserved:mc",
            Some(0),
            3,
            esr("reserved:mc", b"abc"),
        )
        .unwrap();
        engram_core::cut::CutItem {
            session_ref: session,
            stream: "reserved:mc".into(),
            end_offset: 3,
            digest: one_pass_sha256(b"abc"),
        }
    }
    /// Record the session's lease in `state`, the lease column the door
    /// append reads inside its transaction.
    fn lease_in(s: &EngramStore, session: [u8; 16], state: LeaseState) {
        s.put_lease_state(&LeaseRow {
            session_ref: session,
            state,
            classification_term: Some(1),
            classification_token_hash: Some([0; 32]),
            classification_cloud_durable: Some(false),
            last_token_hash: None,
            acquire_id: None,
            pub_ok: LeasePubOk::Ok,
            renewal_deadline_unix_ms: None,
            ack_through_seq: 0,
        })
        .unwrap();
    }
    fn cut_row(outcome: CutOutcome) -> CutRow {
        let CutOutcome::Row(row) = outcome else {
            panic!("expected cut row: {outcome:?}")
        };
        row
    }
    fn cut_code(outcome: CutOutcome) -> String {
        let CutOutcome::Refused { code, .. } = outcome else {
            panic!("expected refusal")
        };
        code
    }

    #[test]
    fn cut_seal_checks_and_insert_survive_restart_atomically() {
        let (dir, s) = store();
        let item = cut_fixture(&s, [1; 16]);
        let mut wrong = item.clone();
        wrong.digest = [0; 32];
        assert_eq!(
            cut_code(s.seal_session_cut([9; 16], &[wrong], [2; 16]).unwrap()),
            "cut_digest_mismatch"
        );
        let mut wrong = item.clone();
        wrong.end_offset = 2;
        assert_eq!(
            cut_code(s.seal_session_cut([9; 16], &[wrong], [2; 16]).unwrap()),
            "cut_end_mismatch"
        );
        let mut wrong = item.clone();
        wrong.stream = "reserved:missing".into();
        assert_eq!(
            cut_code(s.seal_session_cut([9; 16], &[wrong], [2; 16]).unwrap()),
            "cut_item_unknown"
        );
        s.inner.with_conn(|c|c.execute_batch("CREATE TRIGGER fail_cut_container BEFORE INSERT ON session_cut_containers BEGIN SELECT RAISE(ABORT,'test rollback'); END;")).unwrap();
        assert!(s
            .seal_session_cut([9; 16], std::slice::from_ref(&item), [2; 16])
            .is_err());
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert!(s.session_cut([9; 16]).unwrap().is_none());
        assert!(s.session_cut_fence(item.session_ref).unwrap().is_none());
        s.inner
            .with_conn(|c| c.execute_batch("DROP TRIGGER fail_cut_container"))
            .unwrap();
        let sealed = cut_row(
            s.seal_session_cut([9; 16], std::slice::from_ref(&item), [2; 16])
                .unwrap(),
        );
        assert_eq!(sealed.state, CutState::Pending);
        s.append_session_wal(item.session_ref, &esr("reserved:mc", b"d")(3).unwrap())
            .unwrap();
        s.import_session_stream_offsets(
            item.session_ref,
            &BTreeMap::from([("reserved:mc".into(), 4)]),
        )
        .unwrap();
        assert_eq!(
            cut_row(
                s.seal_session_cut([9; 16], std::slice::from_ref(&item), [2; 16])
                    .unwrap()
            ),
            sealed,
            "reseal must check idempotency before current ends"
        );
        let mut different = item;
        different.end_offset = 4;
        assert_eq!(
            cut_code(s.seal_session_cut([9; 16], &[different], [2; 16]).unwrap()),
            "id_reused"
        );
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(s.session_cut([9; 16]).unwrap(), Some(sealed));
        assert_eq!(
            s.session_cut_fence([1; 16]).unwrap(),
            Some(([9; 16], false))
        );
    }

    #[test]
    fn cut_pending_handoff_lookup_and_append_are_fenced() {
        for turn in 0..32u8 {
            let (dir, s) = store();
            let session = [turn; 16];
            let item = cut_fixture(&s, session);
            let s = std::sync::Arc::new(s);
            let (paused, wait) = std::sync::mpsc::channel();
            let (resume, continued) = std::sync::mpsc::channel();
            let admitting = std::sync::Arc::clone(&s);
            let thread = std::thread::spawn(move || {
                CUT_ADMISSION_INTERLEAVE.with(|h| {
                    *h.borrow_mut() = Some(Box::new(move || {
                        paused.send(()).unwrap();
                        continued.recv().unwrap();
                    }))
                });
                admitting
                    .append_session_door_record(
                        session,
                        "reserved:mc",
                        3,
                        1,
                        || true,
                        esr("reserved:mc", b"d"),
                    )
                    .unwrap()
            });
            wait.recv().unwrap();
            assert_eq!(
                cut_row(s.seal_session_cut([99; 16], &[item], [2; 16]).unwrap()).state,
                CutState::Pending
            );
            resume.send(()).unwrap();
            assert_eq!(
                thread.join().unwrap(),
                DoorAppend::Fenced {
                    cut_id: [99; 16],
                    handed_off: false
                },
                "seal pending must never coexist with an appended record"
            );
            drop(s);
            let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
            assert_eq!(s.session_stream_offsets(session).unwrap()["reserved:mc"], 3);
            assert_eq!(s.session_wal_watermark(session).unwrap(), 1);
            assert_eq!(index_rows(&s, session).len(), 1);
            drop(s);
            std::fs::remove_dir_all(dir).unwrap();
        }
        let (dir, s) = store();
        let item = cut_fixture(&s, [1; 16]);
        lease_in(&s, [1; 16], LeaseState::Active);
        assert!(matches!(
            s.append_session_door_record(
                [1; 16],
                "reserved:mc",
                3,
                1,
                || true,
                esr("reserved:mc", b"d")
            )
            .unwrap(),
            DoorAppend::Record(SessionRecordAppend::Appended { .. })
        ));
        assert_eq!(
            cut_code(s.seal_session_cut([9; 16], &[item], [2; 16]).unwrap()),
            "cut_end_mismatch"
        );
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(s.session_stream_offsets([1; 16]).unwrap()["reserved:mc"], 4);
        assert!(s.session_cut([9; 16]).unwrap().is_none());
    }

    #[test]
    fn door_append_admits_only_a_writable_lease_in_its_transaction() {
        let (dir, s) = store();
        let session = [3; 16];
        let append = |from: u64| {
            s.append_session_door_record(
                session,
                "reserved:mc",
                from,
                1,
                || true,
                esr("reserved:mc", b"d"),
            )
            .unwrap()
        };
        assert_eq!(append(0), DoorAppend::LeaseNotWritable(None));
        for state in [
            LeaseState::Inactive,
            LeaseState::LocalOnly,
            LeaseState::Handoff,
            LeaseState::TakeoverVerify,
            LeaseState::Ambiguous,
            LeaseState::AcquireAmbiguous,
            LeaseState::Parked,
            LeaseState::Forked,
        ] {
            lease_in(&s, session, state);
            assert_eq!(append(0), DoorAppend::LeaseNotWritable(Some(state)));
        }
        assert_eq!(s.session_wal_watermark(session).unwrap(), 0);
        assert!(s.session_stream_offsets(session).unwrap().is_empty());
        // The door checks the lease before it calls the store. A lease that
        // moves to takeover verification after that check, here inside the
        // pre-transaction hook, must still refuse the append.
        lease_in(&s, session, LeaseState::Active);
        let s = std::sync::Arc::new(s);
        let flipping = std::sync::Arc::clone(&s);
        CUT_ADMISSION_INTERLEAVE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                lease_in(&flipping, session, LeaseState::TakeoverVerify)
            }))
        });
        assert_eq!(
            s.append_session_door_record(
                session,
                "reserved:mc",
                0,
                1,
                || true,
                esr("reserved:mc", b"d")
            )
            .unwrap(),
            DoorAppend::LeaseNotWritable(Some(LeaseState::TakeoverVerify))
        );
        assert_eq!(s.session_wal_watermark(session).unwrap(), 0);
        for (from, state) in [(0, LeaseState::Active), (1, LeaseState::Uncertain)] {
            lease_in(&s, session, state);
            assert!(matches!(
                s.append_session_door_record(
                    session,
                    "reserved:mc",
                    from,
                    1,
                    || true,
                    esr("reserved:mc", b"d")
                )
                .unwrap(),
                DoorAppend::Record(SessionRecordAppend::Appended { .. })
            ));
        }
        assert_eq!(s.session_wal_watermark(session).unwrap(), 2);
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn door_append_rechecks_write_authority_inside_its_transaction() {
        let (dir, s) = store();
        let session = [4; 16];
        lease_in(&s, session, LeaseState::Active);
        // The caller's grant was live when it checked before calling the
        // store, and lapsed while it waited. The lease row still says Active.
        let checks = std::cell::Cell::new(0);
        assert_eq!(
            s.append_session_door_record(
                session,
                "reserved:mc",
                0,
                1,
                || {
                    checks.set(checks.get() + 1);
                    false
                },
                esr("reserved:mc", b"d")
            )
            .unwrap(),
            DoorAppend::AuthorityLapsed
        );
        assert_eq!(checks.get(), 1);
        assert_eq!(s.session_wal_watermark(session).unwrap(), 0);
        assert!(s.session_stream_offsets(session).unwrap().is_empty());
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cut_publish_reservation_abort_and_stale_end_are_conditional() {
        let (dir, s) = store();
        let item = cut_fixture(&s, [1; 16]);
        s.seal_session_cut([9; 16], std::slice::from_ref(&item), [2; 16])
            .unwrap();
        assert_eq!(
            cut_row(s.abort_session_cut([9; 16]).unwrap()).state,
            CutState::Aborted
        );
        assert!(
            !cut_row(s.prepare_session_cut([9; 16], true).unwrap()).publish_sent,
            "aborted cuts must not reserve a PUT"
        );
        for state in [CutState::Published, CutState::Failed] {
            assert_eq!(
                cut_row(s.resolve_session_cut([9; 16], state, None).unwrap()).state,
                CutState::Aborted,
                "late publication must not overwrite abort"
            );
        }
        s.seal_session_cut([8; 16], std::slice::from_ref(&item), [2; 16])
            .unwrap();
        assert!(cut_row(s.prepare_session_cut([8; 16], true).unwrap()).publish_sent);
        assert_eq!(
            cut_row(s.abort_session_cut([8; 16]).unwrap()).state,
            CutState::Pending,
            "sent cuts require receipt reconciliation"
        );
        s.resolve_session_cut([8; 16], CutState::Published, None)
            .unwrap();
        let aborted_move = cut_row(s.abort_session_cut([8; 16]).unwrap());
        assert!(aborted_move.abort_requested && !aborted_move.fenced);
        s.seal_session_cut([7; 16], std::slice::from_ref(&item), [2; 16])
            .unwrap();
        s.append_session_wal([1; 16], &esr("reserved:mc", b"d")(3).unwrap())
            .unwrap();
        s.import_session_stream_offsets([1; 16], &BTreeMap::from([("reserved:mc".into(), 4)]))
            .unwrap();
        let stale = cut_row(s.prepare_session_cut([7; 16], true).unwrap());
        assert_eq!(stale.state, CutState::Failed);
        assert!(stale.failure.unwrap().contains("cut_end_stale"));
        assert!(!stale.publish_sent && !stale.fenced);
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(
            s.session_cut([9; 16]).unwrap().unwrap().state,
            CutState::Aborted
        );
        assert_eq!(s.session_cut([8; 16]).unwrap().unwrap(), aborted_move);
        assert_eq!(
            s.session_cut([7; 16]).unwrap().unwrap().state,
            CutState::Failed
        );
    }

    #[test]
    fn cut_move_latches_and_progress_survive_restart() {
        let (dir, s) = store();
        let item = cut_fixture(&s, [1; 16]);
        assert_eq!(cut_code(s.start_cut_handoff([9; 16]).unwrap()), "not_found");
        s.seal_session_cut([9; 16], std::slice::from_ref(&item), [2; 16])
            .unwrap();
        assert_eq!(
            cut_code(s.start_cut_handoff([9; 16]).unwrap()),
            "cut_not_published"
        );
        s.resolve_session_cut([9; 16], CutState::Published, None)
            .unwrap();
        s.inner.with_conn(|c|c.execute_batch("CREATE TRIGGER fail_latch BEFORE INSERT ON session_handed_off BEGIN SELECT RAISE(ABORT,'test rollback'); END;")).unwrap();
        assert!(s.start_cut_handoff([9; 16]).is_err());
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert!(s.session_cut([9; 16]).unwrap().unwrap().handoff.is_empty());
        assert_eq!(
            s.session_cut_fence([1; 16]).unwrap(),
            Some(([9; 16], false))
        );
        s.inner
            .with_conn(|c| c.execute_batch("DROP TRIGGER fail_latch"))
            .unwrap();
        s.start_cut_handoff([9; 16]).unwrap();
        assert_eq!(
            cut_code(s.abort_session_cut([9; 16]).unwrap()),
            "cut_handoff_started"
        );
        assert_eq!(
            s.append_session_door_record(
                [1; 16],
                "reserved:mc",
                3,
                1,
                || true,
                esr("reserved:mc", b"d")
            )
            .unwrap(),
            DoorAppend::Fenced {
                cut_id: [9; 16],
                handed_off: true
            }
        );
        s.advance_cut_move([9; 16], false, [1; 16], "in_progress", "taken_over")
            .unwrap();
        s.advance_cut_move([9; 16], false, [1; 16], "taken_over", "failed:unavailable")
            .unwrap();
        assert_eq!(
            cut_code(
                s.start_cut_takeover([9; 16], std::slice::from_ref(&item), [2; 16])
                    .unwrap()
            ),
            "invalid_request"
        );
        s.start_cut_takeover([8; 16], std::slice::from_ref(&item), [3; 16])
            .unwrap();
        s.advance_cut_move([8; 16], true, [1; 16], "in_progress", "taken")
            .unwrap();
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(
            s.session_cut([9; 16]).unwrap().unwrap().handoff[&cut_hex(&[1; 16])],
            "taken_over"
        );
        assert_eq!(
            s.session_cut([8; 16]).unwrap().unwrap().takeover[&cut_hex(&[1; 16])],
            "taken"
        );
        assert_eq!(
            s.accept_cut_containers(std::slice::from_ref(&item))
                .unwrap(),
            vec![[1; 16]]
        );
        assert!(s.accept_cut_containers(&[item]).unwrap().is_empty());
        s.start_cut_handoff([9; 16]).unwrap();
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert!(
            s.session_cut_fence([1; 16]).unwrap().is_none(),
            "an old completed handoff must not re-latch after accept"
        );
        assert_eq!(s.session_stream_offsets([1; 16]).unwrap()["reserved:mc"], 3);
    }

    #[test]
    fn empty_cut_lifecycle_seals_hands_off_and_refuses_late_abort() {
        let (dir, s) = store();
        let empty = cut_row(s.seal_session_cut([5; 16], &[], [2; 16]).unwrap());
        assert_eq!(empty.state, CutState::Pending);
        assert!(empty.items.is_empty());
        assert_eq!(empty.digest, engram_core::cut::items_digest(&[]).unwrap());
        assert_eq!(
            cut_row(s.seal_session_cut([5; 16], &[], [2; 16]).unwrap()),
            empty,
            "an empty reseal is idempotent"
        );
        let item = cut_fixture(&s, [1; 16]);
        assert_eq!(
            cut_code(
                s.seal_session_cut([5; 16], std::slice::from_ref(&item), [2; 16])
                    .unwrap()
            ),
            "id_reused",
            "items for an empty cut's id must be id_reused"
        );
        assert_eq!(
            s.session_cut_fence([1; 16]).unwrap(),
            None,
            "an empty cut fences no container"
        );
        assert!(cut_row(s.prepare_session_cut([5; 16], true).unwrap()).publish_sent);
        s.resolve_session_cut([5; 16], CutState::Published, None)
            .unwrap();
        let handed = cut_row(s.start_cut_handoff([5; 16]).unwrap());
        assert!(handed.handoff.is_empty() && handed.handoff_started && !handed.fenced);
        assert_eq!(
            cut_code(s.abort_session_cut([5; 16]).unwrap()),
            "cut_handoff_started",
            "abort after an empty cut's handoff must be refused like any other"
        );
        // Abort before handoff, on a separate empty cut that published.
        s.seal_session_cut([6; 16], &[], [2; 16]).unwrap();
        s.prepare_session_cut([6; 16], true).unwrap();
        s.resolve_session_cut([6; 16], CutState::Published, None)
            .unwrap();
        let aborted = cut_row(s.abort_session_cut([6; 16]).unwrap());
        assert_eq!(aborted.state, CutState::Published);
        assert!(aborted.abort_requested && !aborted.handoff_started);
        // A cut aborted before its manifest was reserved never publishes.
        s.seal_session_cut([4; 16], &[], [2; 16]).unwrap();
        assert_eq!(
            cut_row(s.abort_session_cut([4; 16]).unwrap()).state,
            CutState::Aborted
        );
        // The receiver records an empty incoming cut with no takeover jobs.
        let incoming = cut_row(s.start_cut_takeover([3; 16], &[], [7; 16]).unwrap());
        assert!(!incoming.local && incoming.takeover.is_empty());
        assert!(s.accept_cut_containers(&[]).unwrap().is_empty());
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(s.session_cut([5; 16]).unwrap(), Some(handed));
    }

    #[test]
    fn cut_foreign_loss_and_abort_refusal_survive_restart() {
        let (dir, s) = store();
        let item = cut_fixture(&s, [1; 16]);
        let lease = LeaseRow {
            session_ref: [1; 16],
            state: LeaseState::Active,
            classification_term: Some(3),
            classification_token_hash: Some([1; 32]),
            classification_cloud_durable: Some(true),
            last_token_hash: Some([1; 32]),
            acquire_id: None,
            pub_ok: LeasePubOk::Ok,
            renewal_deadline_unix_ms: Some(5),
            ack_through_seq: 0,
        };
        s.put_lease_state(&lease).unwrap();
        s.seal_session_cut([9; 16], &[item], [2; 16]).unwrap();
        assert!(s.record_cut_lease_loss(&lease, 4, [5; 32], true).unwrap());
        assert!(!s.record_cut_lease_loss(&lease, 3, [1; 32], false).unwrap());
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(
            s.get_lease_state([1; 16]).unwrap().unwrap().state,
            LeaseState::LocalOnly
        );
        assert_eq!(
            s.lease_loss_cause([1; 16]).unwrap(),
            Some(LeaseLossCause::ForeignHolder)
        );
        assert_eq!(
            cut_code(s.abort_session_cut([9; 16]).unwrap()),
            "cut_handoff_started"
        );
    }

    #[test]
    fn unenroll_generation_is_transactional_and_survives_restart() {
        let (dir, s) = store();
        let old = s.enrollment_scope().unwrap();
        let lease = LeaseRow {
            session_ref: [1; 16],
            state: LeaseState::LocalOnly,
            classification_term: None,
            classification_token_hash: None,
            classification_cloud_durable: None,
            last_token_hash: None,
            acquire_id: None,
            pub_ok: LeasePubOk::Ok,
            renewal_deadline_unix_ms: None,
            ack_through_seq: 0,
        };
        s.inner.with_conn(|conn| conn.execute_batch(
            "CREATE TRIGGER refuse_clear BEFORE DELETE ON generation_seq_watermark BEGIN SELECT RAISE(ABORT,'injected clear failure'); END;"
        )).unwrap();
        assert!(s.clear_for_unenroll().is_err());
        old.initialize_lease_state(&lease).unwrap();
        s.inner
            .with_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_clear"))
            .unwrap();
        s.clear_for_unenroll().unwrap();
        assert!(matches!(
            old.initialize_lease_state(&lease),
            Err(EngramStoreError::Conflict(StoreConflict {
                reason: "enrollment_changed"
            }))
        ));
        assert!(s.get_lease_state(lease.session_ref).unwrap().is_none());
        let fresh = s.enrollment_scope().unwrap();
        fresh.initialize_lease_state(&lease).unwrap();
        let generation = fresh.enrollment_generation.unwrap();
        assert_eq!(generation, old.enrollment_generation.unwrap() + 1);
        drop(fresh);
        drop(old);
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(
            s.enrollment_scope().unwrap().enrollment_generation,
            Some(generation)
        );
        assert_eq!(
            s.get_lease_state(lease.session_ref).unwrap().unwrap(),
            lease
        );
    }

    /// Row counts for the participant byte-stream, cut and per-container handoff
    /// tables, keyed by table.
    fn session_door_counts(s: &EngramStore) -> BTreeMap<&'static str, i64> {
        [
            "session_record_index",
            "session_wal_records",
            "session_stream_offsets",
            "session_cuts",
            "session_cut_containers",
            "session_handed_off",
            "session_cut_cancelled_floors",
            "session_released_cuts",
        ]
        .into_iter()
        .map(|table| {
            let count = s
                .inner
                .with_conn(|conn| {
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                })
                .unwrap();
            (table, count)
        })
        .collect()
    }

    /// Populate participant byte-stream and cut coordination tables for two
    /// sessions: indexed WAL records; a published cut with an outgoing handoff
    /// job and a per-container latch blocking appends on session 1; a pending
    /// cut with its manifest write reserved on session 2; and an incoming
    /// takeover job.
    fn populate_session_door(
        s: &EngramStore,
    ) -> (engram_core::cut::CutItem, engram_core::cut::CutItem) {
        let first = cut_fixture(s, [1; 16]);
        let second = cut_fixture(s, [2; 16]);
        s.seal_session_cut([9; 16], std::slice::from_ref(&first), [3; 16])
            .unwrap();
        s.resolve_session_cut([9; 16], CutState::Published, None)
            .unwrap();
        s.start_cut_handoff([9; 16]).unwrap();
        s.seal_session_cut([7; 16], std::slice::from_ref(&second), [3; 16])
            .unwrap();
        assert!(cut_row(s.prepare_session_cut([7; 16], true).unwrap()).publish_sent);
        s.start_cut_takeover([8; 16], std::slice::from_ref(&first), [4; 16])
            .unwrap();
        s.with_conn_fenced(|conn| {
            retention::save_released_cut(conn, [99; 16], ReleasedCutOutcome::Aborted)
        })
        .unwrap();
        let counts = session_door_counts(s);
        assert!(
            counts.values().all(|n| *n > 0),
            "the fixture must populate every session-door table: {counts:?}"
        );
        assert_eq!(s.session_cut_fence([1; 16]).unwrap(), Some(([9; 16], true)));
        (first, second)
    }

    /// Re-enrolment under the same account or another one must not reuse the
    /// previous account's participant records, stream indexes/offsets, cut jobs
    /// or per-container handoff latches. Stale cuts or latches would reject new
    /// appends, jobs could resume under the wrong account, and an old stream hash
    /// could attach new bytes to old history.
    #[test]
    fn unenroll_clears_every_session_door_table_across_restart() {
        let (dir, s) = store();
        let (item, _) = populate_session_door(&s);

        s.clear_for_unenroll().unwrap();
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();

        let counts = session_door_counts(&s);
        assert!(
            counts.values().all(|n| *n == 0),
            "session-door state survived an unenrolment: {counts:?}"
        );
        assert!(s.session_cuts().unwrap().is_empty());
        assert_eq!(s.session_cut_fence([1; 16]).unwrap(), None);
        assert_eq!(s.session_cut_fence([2; 16]).unwrap(), None);
        // The stream starts again at offset 0 and is indexed afresh, so the
        // same cut id seals as a new cut rather than answering id_reused.
        lease_in(&s, [1; 16], LeaseState::Active);
        assert_eq!(
            s.append_session_door_record(
                [1; 16],
                "reserved:mc",
                0,
                3,
                || true,
                esr("reserved:mc", b"abc")
            )
            .unwrap(),
            DoorAppend::Record(SessionRecordAppend::Appended {
                seq: 1,
                offset: 0,
                end_offset: 3
            })
        );
        assert_eq!(
            cut_row(s.seal_session_cut([9; 16], &[item], [5; 16]).unwrap()).author,
            [5; 16]
        );
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A completed purge drops the cloud-coordination rows in the same
    /// transaction that records the purge, and keeps the session WAL and its
    /// record index, which local-only mode still reads and seals from.
    #[test]
    fn purge_completion_drops_cut_coordination_and_keeps_local_session_data() {
        let (dir, s) = store();
        let (_, second) = populate_session_door(&s);
        let before = session_door_counts(&s);
        s.put_pending_purge(PendingPurge {
            account_id: [6; 16],
        })
        .unwrap();

        s.complete_pending_purge([6; 16]).unwrap();
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();

        assert!(s.cloud_purged().unwrap());
        let after = session_door_counts(&s);
        for table in CUT_COORDINATION_TABLES {
            assert_eq!(after[table], 0, "{table} survived a completed purge");
        }
        for table in [
            "session_record_index",
            "session_wal_records",
            "session_stream_offsets",
        ] {
            assert_eq!(after[table], before[table], "{table} is local data");
        }
        assert_eq!(s.session_cut_fence([1; 16]).unwrap(), None);
        lease_in(&s, [1; 16], LeaseState::Active);
        assert_eq!(
            s.append_session_door_record(
                [1; 16],
                "reserved:mc",
                3,
                1,
                || true,
                esr("reserved:mc", b"d")
            )
            .unwrap(),
            DoorAppend::Record(SessionRecordAppend::Appended {
                seq: 2,
                offset: 3,
                end_offset: 4
            })
        );
        assert!(s
            .session_stream_digest([1; 16], "reserved:mc", 3)
            .unwrap()
            .is_some());
        assert_eq!(
            cut_row(s.seal_session_cut([7; 16], &[second], [5; 16]).unwrap()).author,
            [5; 16]
        );
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_default_memstatus_is_disabled() {
        // Query the linked SQLite library, not the configured compiler flags:
        // enabling memory accounting would restore a cross-connection mutex.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let enabled: i32 = conn
            .query_row(
                "SELECT sqlite_compileoption_used('DEFAULT_MEMSTATUS=0')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(enabled, 1);
    }

    #[test]
    fn sqlite_dbpage_remains_enabled() {
        // PageDb capture needs the pager's WAL-consistent view of each page.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let enabled: i32 = conn
            .query_row(
                "SELECT sqlite_compileoption_used('ENABLE_DBPAGE_VTAB')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(enabled, 1);
    }

    fn store_dir() -> std::path::PathBuf {
        // Unique per call WITHIN the process: SystemTime alone is
        // microsecond-grained on macOS, so two parallel test threads
        // can collide on it (observed as a flaky lease Held).
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-store-test-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn descriptor_at(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "engram-test".to_string(),
            storage_namespace: "engram".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().to_string(),
            },
        }
    }

    fn store() -> (std::path::PathBuf, EngramStore) {
        let dir = store_dir();
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        (dir, s)
    }

    fn hex_array<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2);
        let mut bytes = [0u8; N];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap();
        }
        bytes
    }

    fn session_wal_rows(s: &EngramStore, session_ref: [u8; 16]) -> Vec<(u64, Vec<u8>)> {
        s.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT seq,bytes FROM session_wal_records
                     WHERE session_ref=?1 ORDER BY seq",
                )?;
                let rows = statement
                    .query_map(params![session_ref], |row| {
                        Ok((row.get::<_, i64>(0)? as u64, row.get::<_, Vec<u8>>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }

    #[test]
    fn wal_watermark_survives_a_fully_pruned_settled_fold() {
        let (dir, s) = store();
        let session = [5; 16];
        for _ in 0..5 {
            s.append_session_wal(session, b"record").unwrap();
        }
        let mut plan = sample_fold_plan();
        plan.last_seq = 5;
        plan.retention_floor = plan.last_seq + 1;
        s.put_writer_fold_plan(session, &plan, &[]).unwrap();
        s.complete_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        assert!(s.pending_writer_fold_plan(session).unwrap().is_none());
        assert!(session_wal_rows(&s, session).is_empty());
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(s.session_wal_watermark(session).unwrap(), 5);
        assert_eq!(s.append_session_wal(session, b"next").unwrap(), 6);
    }

    #[test]
    fn held_wal_range_and_reads_skip_seqs_a_fold_pruned() {
        let (_dir, s) = store();
        let session = [6; 16];
        assert_eq!(s.session_wal_held_range(session).unwrap(), None);
        assert_eq!(s.read_held_session_wal(session, 1).unwrap(), None);
        for record in [b"one", b"two", b"six", b"ten"] {
            s.append_session_wal(session, record).unwrap();
        }
        // A completed fold with retention floor 3 deletes seqs 1 and 2.
        let mut plan = sample_fold_plan();
        plan.covered_through = 0;
        plan.last_seq = 4;
        plan.retention_floor = 3;
        s.put_writer_fold_plan(session, &plan, &[]).unwrap();
        s.complete_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        assert_eq!(s.session_wal_held_range(session).unwrap(), Some((3, 4)));
        assert_eq!(s.read_held_session_wal(session, 1).unwrap(), None);
        assert_eq!(s.read_held_session_wal(session, 2).unwrap(), None);
        assert_eq!(
            s.read_held_session_wal(session, 3).unwrap().as_deref(),
            Some(&b"six"[..])
        );
        assert_eq!(
            s.read_held_session_wal(session, 4).unwrap().as_deref(),
            Some(&b"ten"[..])
        );
        assert_eq!(s.read_held_session_wal(session, 5).unwrap(), None);
        assert!(
            s.read_session_wal(session, 1, 1).is_err(),
            "the strict range reader still refuses a pruned seq"
        );
        assert_eq!(s.session_wal_held_range([7; 16]).unwrap(), None);
    }

    #[test]
    fn pending_tail_claim_rejects_rebinding_every_field() {
        let (_dir, s) = store();
        let claim = sample_completed_tail([5; 16]).claim;
        s.put_pending_tail_claim(&claim).unwrap();
        s.put_pending_tail_claim(&claim).unwrap();
        for field in 0..8 {
            let mut other = claim.clone();
            match field {
                0 => other.claim_seq += 1,
                1 => other.first_seq += 1,
                2 => other.last_seq += 1,
                3 => other.object_id[0] ^= 1,
                4 => other.wire_len += 1,
                5 => other.wire_b3[0] ^= 1,
                6 => other.account_generation += 1,
                _ => other.key_epoch += 1,
            }
            let result = s.put_pending_tail_claim(&other);
            assert!(
                matches!(result, Err(EngramStoreError::Conflict(_))),
                "rebound field {field}: {result:?}"
            );
            assert_eq!(
                s.pending_tail_claim(claim.session_ref).unwrap(),
                Some(claim.clone())
            );
        }
    }

    #[test]
    fn store_conflicts_preserve_type_and_reason() {
        let (_dir, s) = store();
        let attempt = PublicationAttemptRow {
            generation_seq: 1,
            pub_id: [1; 16],
            attempt: 0,
        };
        s.put_publication_attempt(&attempt).unwrap();
        let other = PublicationAttemptRow {
            pub_id: [2; 16],
            ..attempt
        };
        match s.put_publication_attempt(&other).unwrap_err() {
            EngramStoreError::Conflict(conflict) => {
                assert_eq!(conflict.reason, "publication attempt is immutable")
            }
            error => panic!("untyped conflict: {error:?}"),
        }
        assert_eq!(s.publication_attempt(1).unwrap().unwrap().pub_id, [1; 16]);
    }

    #[test]
    fn unknown_lease_loss_cause_refuses_by_name_without_panicking() {
        let (_dir, s) = store();
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("PRAGMA ignore_check_constraints=ON; INSERT INTO lease_state(session_ref,state,updated_at,loss_cause) VALUES(zeroblob(16),'inactive',0,'future_holder');")
        }).unwrap();
        let error = s.lease_loss_cause([0; 16]).unwrap_err();
        assert!(error.to_string().contains("future_holder"));
    }

    #[test]
    fn descriptor_rejection_resolution_survives_generation_retirement() {
        let (_dir, s) = store();
        let first = seed_generation(&s, 1);
        s.record_descriptor_rejection(&[("m".into(), "rejected".into())])
            .unwrap();
        let second = seed_generation(&s, 2);
        s.delete_generation(second, "superseded").unwrap();
        s.delete_generation(first, "superseded").unwrap();
        let status = s.descriptor_rejection_status().unwrap().unwrap();
        assert_eq!(status.rejected_generation, Some(first));
        assert_eq!(status.newest_generation, Some(second));
        assert!(!status.active());
        s.record_descriptor_rejection(&[("m".into(), "again".into())])
            .unwrap();
        assert_eq!(
            s.descriptor_rejection_status()
                .unwrap()
                .unwrap()
                .rejected_generation,
            Some(second)
        );
    }

    /// A generation captured WITH a rejected module carried forward must not
    /// read as the clean capture that resolves the rejection.
    #[test]
    fn a_generation_that_carried_a_rejected_module_keeps_the_rejection_active() {
        let (_dir, s) = store();
        assert!(s.mark_descriptor_rejection_generation(1).is_err());
        let before = seed_generation(&s, 1);
        s.record_descriptor_rejection(&[("models".into(), "descriptor rejected".into())])
            .unwrap();
        let carried = seed_generation(&s, 2);
        let unmarked = s.descriptor_rejection_status().unwrap().unwrap();
        assert_eq!(unmarked.rejected_generation, Some(before));
        assert!(
            !unmarked.active(),
            "control: an unmarked newer generation resolves"
        );
        s.mark_descriptor_rejection_generation(carried).unwrap();
        let marked = s.descriptor_rejection_status().unwrap().unwrap();
        assert_eq!(marked.rejected_generation, Some(carried));
        assert_eq!(marked.count, 1, "positioning is not another rejection");
        assert!(marked.active());
        seed_generation(&s, 3);
        assert!(!s.descriptor_rejection_status().unwrap().unwrap().active());
    }

    #[test]
    fn generation_decoder_rejects_out_of_range_epoch() {
        let (_dir, s) = store();
        let seq = seed_generation(&s, 1);
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE generations SET key_epoch=4294967296 WHERE device_seq=?1",
                    params![seq],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(s.generation(Some(seq)).is_err());
    }

    #[test]
    fn lease_deadline_overflow_is_named_and_does_not_persist() {
        let (_dir, s) = store();
        let row = LeaseRow {
            session_ref: [1; 16],
            state: LeaseState::Inactive,
            classification_term: None,
            classification_token_hash: None,
            classification_cloud_durable: None,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            pub_ok: LeasePubOk::Ok,
            renewal_deadline_unix_ms: Some(u64::MAX),
        };
        let error = s.put_lease_state(&row).unwrap_err();
        assert!(
            error.to_string().contains("renewal_deadline_unix_ms"),
            "{error}"
        );
        assert!(s.get_lease_state(row.session_ref).unwrap().is_none());
    }

    #[test]
    fn closure_entries_decode_error_names_its_selected_column() {
        let error = decode_entry_references(b"not json".to_vec()).unwrap_err();
        assert!(matches!(
            error,
            rusqlite::Error::FromSqlConversionFailure(14, Type::Blob, _)
        ));
    }

    #[test]
    fn protected_union_readback_failure_rolls_back_the_write() {
        let (_dir, s) = store();
        s.inner.with_conn_fenced(|conn| conn.execute_batch("CREATE TRIGGER corrupt_union AFTER INSERT ON session_protected_unions BEGIN UPDATE session_protected_unions SET token_object_id=zeroblob(16) WHERE session_ref=NEW.session_ref; END;")).unwrap();
        assert!(s
            .put_session_protected_union([1; 16], [2; 16], 1, &[[3; 16]])
            .is_err());
        assert!(s.session_protected_union([1; 16]).unwrap().is_none());
    }

    fn seed_takeover_protected_union(s: &EngramStore, seq: u64) -> SessionProtectedUnionRow {
        s.put_lease_state(&LeaseRow {
            session_ref: [1; 16],
            state: LeaseState::TakeoverVerify,
            pub_ok: LeasePubOk::Ok,
            classification_term: Some(7),
            classification_token_hash: None,
            classification_cloud_durable: None,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
        s.put_session_protected_union([1; 16], [2; 16], seq, &[[3; 16]])
            .unwrap();
        s.session_protected_union([1; 16]).unwrap().unwrap()
    }

    fn assert_takeover_protected_union_refused(
        s: &EngramStore,
        observed: &SessionProtectedUnionRow,
        term: u64,
        cloud_seq: u64,
        reason: &str,
    ) {
        let before = s.session_protected_union(observed.session_ref).unwrap();
        let error = s
            .restore_takeover_session_protected_union(
                observed,
                term,
                [4; 16],
                cloud_seq,
                &[[5; 16]],
            )
            .unwrap_err();
        assert!(
            matches!(&error, EngramStoreError::Conflict(conflict) if conflict.reason == reason),
            "{error:?}"
        );
        assert_eq!(
            s.session_protected_union(observed.session_ref).unwrap(),
            before
        );
    }

    #[test]
    fn confirmed_tail_union_restore_accepts_same_sequence_and_later_orphans() {
        for ahead in [0, 8] {
            let (_dir, store) = store();
            let session = [0x75; 16];
            store
                .put_session_protected_union(session, [0x76; 16], 2 + ahead, &[[0x77; 16]])
                .unwrap();
            store
                .put_session_root(&SessionRootRow {
                    session_ref: session,
                    token_seq: 1,
                    last_verified_token_hash: [0x78; 32],
                })
                .unwrap();
            let observed = store.session_protected_union(session).unwrap().unwrap();
            store
                .restore_confirmed_tail_session_protected_union(
                    &observed,
                    [0x79; 16],
                    2,
                    &[[0x79; 16], [0x78; 16], [0x79; 16]],
                )
                .unwrap();
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(SessionProtectedUnionRow {
                    session_ref: session,
                    token_object_id: [0x79; 16],
                    token_seq: 2,
                    roots: vec![[0x78; 16], [0x79; 16]],
                })
            );
        }
    }

    #[test]
    fn confirmed_tail_union_restore_preserves_live_pending_binding() {
        for sent in [false, true] {
            let (_dir, store) = store();
            let session = [0x75; 16];
            let mut live = sample_fold_plan();
            live.objects[0].object_type = 4;
            store.put_writer_fold_plan(session, &live, &[]).unwrap();
            if sent {
                store
                    .mark_writer_fold_cas_sent(session, live.token_header_hash)
                    .unwrap();
            }
            store
                .put_session_protected_union(
                    session,
                    live.objects[0].object_id,
                    live.token_seq,
                    &[[0x78; 16]],
                )
                .unwrap();
            let observed = store.session_protected_union(session).unwrap().unwrap();
            let error = store
                .restore_confirmed_tail_session_protected_union(
                    &observed,
                    [0x79; 16],
                    live.token_seq,
                    &[[0x79; 16]],
                )
                .unwrap_err();
            assert!(error.to_string().contains(if sent {
                "another sent pending fold"
            } else {
                "pending plan changed"
            }));
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(observed)
            );
            assert_eq!(store.pending_writer_fold_plan(session).unwrap(), Some(live));
            assert_eq!(store.writer_fold_cas_sent(session).unwrap(), sent);
        }
    }

    #[test]
    fn confirmed_tail_union_restore_fences_snapshot_and_confirmation_watermarks() {
        for completed in [false, true] {
            let (_dir, store) = store();
            let session = [0x75; 16];
            let plan = sample_fold_plan();
            store
                .put_session_protected_union(session, [0x76; 16], plan.token_seq, &[[0x77; 16]])
                .unwrap();
            let observed = store.session_protected_union(session).unwrap().unwrap();
            let mut stale = observed.clone();
            stale.roots.push([0x78; 16]);
            let error = store
                .restore_confirmed_tail_session_protected_union(
                    &stale,
                    [0x79; 16],
                    plan.token_seq,
                    &[[0x79; 16]],
                )
                .unwrap_err();
            assert!(error.to_string().contains("snapshot changed"));
            if completed {
                store.put_writer_fold_plan(session, &plan, &[]).unwrap();
                store
                    .complete_writer_fold_plan(session, plan.token_header_hash)
                    .unwrap();
            } else {
                store
                    .put_session_root(&SessionRootRow {
                        session_ref: session,
                        token_seq: plan.token_seq,
                        last_verified_token_hash: [0x78; 32],
                    })
                    .unwrap();
            }
            assert!(store.pending_writer_fold_plan(session).unwrap().is_none());
            let error = store
                .restore_confirmed_tail_session_protected_union(
                    &observed,
                    [0x79; 16],
                    plan.token_seq,
                    &[[0x79; 16]],
                )
                .unwrap_err();
            assert!(error.to_string().contains("overwrite confirmed binding"));
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(observed)
            );
        }
    }

    #[test]
    fn confirmed_fold_union_restore_accepts_same_sequence_and_later_orphans() {
        for ahead in [0, 8] {
            let (_dir, store) = store();
            let session = [0x75; 16];
            let mut plan = sample_fold_plan();
            plan.objects[0].object_type = 4;
            store.put_writer_fold_plan(session, &plan, &[]).unwrap();
            store
                .mark_writer_fold_cas_sent(session, plan.token_header_hash)
                .unwrap();
            store
                .put_session_protected_union(
                    session,
                    [0x76; 16],
                    plan.token_seq + ahead,
                    &[[0x77; 16]],
                )
                .unwrap();
            let observed = store.session_protected_union(session).unwrap().unwrap();
            store
                .restore_confirmed_fold_session_protected_union(
                    &observed,
                    &plan,
                    plan.objects[0].object_id,
                    &[[0x79; 16], [0x78; 16], [0x79; 16]],
                )
                .unwrap();
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(SessionProtectedUnionRow {
                    session_ref: session,
                    token_object_id: plan.objects[0].object_id,
                    token_seq: plan.token_seq,
                    roots: vec![[0x78; 16], [0x79; 16]],
                })
            );
            assert_eq!(store.pending_writer_fold_plan(session).unwrap(), Some(plan));
            assert!(store.writer_fold_cas_sent(session).unwrap());
        }
    }

    #[test]
    fn confirmed_fold_union_restore_preserves_live_pending_binding() {
        for sent in [false, true] {
            let (_dir, store) = store();
            let session = [0x75; 16];
            let mut completing = sample_fold_plan();
            completing.objects[0].object_type = 4;
            let mut live = completing.clone();
            live.token_seq += 1;
            live.token_header_hash = [0x76; 32];
            live.objects[0].object_id = [0x77; 16];
            store.put_writer_fold_plan(session, &live, &[]).unwrap();
            if sent {
                store
                    .mark_writer_fold_cas_sent(session, live.token_header_hash)
                    .unwrap();
            }
            store
                .put_session_protected_union(
                    session,
                    live.objects[0].object_id,
                    live.token_seq,
                    &[[0x78; 16]],
                )
                .unwrap();
            let observed = store.session_protected_union(session).unwrap().unwrap();
            let error = store
                .restore_confirmed_fold_session_protected_union(
                    &observed,
                    &completing,
                    completing.objects[0].object_id,
                    &[[0x79; 16]],
                )
                .unwrap_err();
            assert!(error.to_string().contains(if sent {
                "another sent pending fold"
            } else {
                "pending plan changed"
            }));
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(observed)
            );
            assert_eq!(store.pending_writer_fold_plan(session).unwrap(), Some(live));
            assert_eq!(store.writer_fold_cas_sent(session).unwrap(), sent);
        }
    }

    #[test]
    fn confirmed_fold_union_restore_refuses_confirmed_binding_or_regression() {
        for (root_ahead, completed) in [(0, false), (1, false), (0, true)] {
            let (_dir, store) = store();
            let session = [0x75; 16];
            let mut plan = sample_fold_plan();
            plan.objects[0].object_type = 4;
            store.put_writer_fold_plan(session, &plan, &[]).unwrap();
            store
                .put_session_protected_union(
                    session,
                    [0x76; 16],
                    plan.token_seq + root_ahead,
                    &[[0x77; 16]],
                )
                .unwrap();
            if completed {
                store
                    .complete_writer_fold_plan(session, plan.token_header_hash)
                    .unwrap();
                store.put_writer_fold_plan(session, &plan, &[]).unwrap();
            } else {
                store
                    .put_session_root(&SessionRootRow {
                        session_ref: session,
                        token_seq: plan.token_seq + root_ahead,
                        last_verified_token_hash: [0x78; 32],
                    })
                    .unwrap();
            }
            let observed = store.session_protected_union(session).unwrap().unwrap();
            let error = store
                .restore_confirmed_fold_session_protected_union(
                    &observed,
                    &plan,
                    plan.objects[0].object_id,
                    &[[0x79; 16]],
                )
                .unwrap_err();
            assert!(error.to_string().contains("overwrite confirmed binding"));
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(observed)
            );
            assert_eq!(store.pending_writer_fold_plan(session).unwrap(), Some(plan));
        }
    }

    #[test]
    fn confirmed_fold_union_restore_fences_snapshot_and_token_without_weakening_setter() {
        let (_dir, store) = store();
        let session = [0x75; 16];
        let mut plan = sample_fold_plan();
        plan.objects[0].object_type = 4;
        store.put_writer_fold_plan(session, &plan, &[]).unwrap();
        store
            .put_session_protected_union(session, [0x76; 16], plan.token_seq, &[[0x77; 16]])
            .unwrap();
        let observed = store.session_protected_union(session).unwrap().unwrap();
        for (id, seq) in [
            (plan.objects[0].object_id, plan.token_seq),
            ([0x78; 16], plan.token_seq - 1),
        ] {
            assert!(store
                .put_session_protected_union(session, id, seq, &[[0x79; 16]])
                .is_err());
            assert_eq!(
                store.session_protected_union(session).unwrap(),
                Some(observed.clone())
            );
        }
        let mut stale = observed.clone();
        stale.roots.push([0x78; 16]);
        let error = store
            .restore_confirmed_fold_session_protected_union(
                &stale,
                &plan,
                plan.objects[0].object_id,
                &[[0x79; 16]],
            )
            .unwrap_err();
        assert!(error.to_string().contains("snapshot changed"));
        let error = store
            .restore_confirmed_fold_session_protected_union(
                &observed,
                &plan,
                [0x78; 16],
                &[[0x79; 16]],
            )
            .unwrap_err();
        assert!(error.to_string().contains("token differs from plan"));
        store
            .discard_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        let error = store
            .restore_confirmed_fold_session_protected_union(
                &observed,
                &plan,
                plan.objects[0].object_id,
                &[[0x79; 16]],
            )
            .unwrap_err();
        assert!(error.to_string().contains("no completing plan"));
        assert_eq!(
            store.session_protected_union(session).unwrap(),
            Some(observed)
        );
    }

    #[test]
    fn takeover_protected_union_restore_requires_takeover_verify() {
        for state in [
            LeaseState::Active,
            LeaseState::Uncertain,
            LeaseState::LocalOnly,
        ] {
            let (_dir, s) = store();
            let observed = seed_takeover_protected_union(&s, 9);
            let mut lease = s.get_lease_state(observed.session_ref).unwrap().unwrap();
            lease.state = state;
            s.put_lease_state(&lease).unwrap();
            assert_takeover_protected_union_refused(
                &s,
                &observed,
                7,
                8,
                "takeover protected union lease changed or acquisition incomplete",
            );
        }
    }

    #[test]
    fn takeover_protected_union_restore_requires_expected_term() {
        let (_dir, s) = store();
        let observed = seed_takeover_protected_union(&s, 9);
        assert_takeover_protected_union_refused(
            &s,
            &observed,
            8,
            8,
            "takeover protected union lease changed or acquisition incomplete",
        );
    }

    #[test]
    fn takeover_protected_union_restore_requires_completed_acquisition() {
        let (_dir, s) = store();
        let observed = seed_takeover_protected_union(&s, 9);
        let mut lease = s.get_lease_state(observed.session_ref).unwrap().unwrap();
        lease.acquire_id = Some([9; 16]);
        s.put_lease_state(&lease).unwrap();
        assert_takeover_protected_union_refused(
            &s,
            &observed,
            7,
            8,
            "takeover protected union lease changed or acquisition incomplete",
        );
    }

    #[test]
    fn takeover_protected_union_restore_refuses_changed_snapshot() {
        for column in ["token_object_id", "token_seq", "roots"] {
            let (_dir, s) = store();
            let observed = seed_takeover_protected_union(&s, 9);
            // Simulate a different fenced writer changing each binding field
            // after the takeover importer read its snapshot.
            s.inner
                .with_conn_fenced(|conn| match column {
                    "token_object_id" => conn.execute(
                        "UPDATE session_protected_unions SET token_object_id=?1",
                        params![[6u8; 16]],
                    ),
                    "token_seq" => {
                        conn.execute("UPDATE session_protected_unions SET token_seq=10", [])
                    }
                    "roots" => conn.execute(
                        "UPDATE session_protected_unions SET roots=?1",
                        params![[6u8; 16]],
                    ),
                    _ => unreachable!(),
                })
                .unwrap();
            assert_takeover_protected_union_refused(
                &s,
                &observed,
                7,
                8,
                "takeover protected union snapshot changed",
            );
        }
    }

    #[test]
    fn takeover_protected_union_restore_refuses_sent_pending_fold() {
        let (_dir, s) = store();
        let observed = seed_takeover_protected_union(&s, 20);
        let plan = sample_fold_plan();
        s.put_writer_fold_plan(observed.session_ref, &plan, &[])
            .unwrap();
        s.mark_writer_fold_cas_sent(observed.session_ref, plan.token_header_hash)
            .unwrap();
        assert_takeover_protected_union_refused(
            &s,
            &observed,
            7,
            18,
            "takeover protected union has a sent pending fold",
        );
        assert_eq!(
            s.pending_writer_fold_plan(observed.session_ref).unwrap(),
            Some(plan)
        );
        assert!(s.writer_fold_cas_sent(observed.session_ref).unwrap());
    }

    #[test]
    fn takeover_protected_union_restore_requires_sequence_above_cloud() {
        for cloud_seq in [9, 10] {
            let (_dir, s) = store();
            let observed = seed_takeover_protected_union(&s, 9);
            assert_takeover_protected_union_refused(
                &s,
                &observed,
                7,
                cloud_seq,
                "takeover protected union is not ahead of cloud head",
            );
        }
    }

    #[test]
    fn takeover_protected_union_restore_accepts_distant_orphan() {
        let (_dir, s) = store();
        let observed = seed_takeover_protected_union(&s, 42);
        assert!(s
            .pending_writer_fold_plan(observed.session_ref)
            .unwrap()
            .is_none());
        s.restore_takeover_session_protected_union(
            &observed,
            7,
            [4; 16],
            3,
            &[[6; 16], [5; 16], [6; 16]],
        )
        .unwrap();
        assert_eq!(
            s.session_protected_union(observed.session_ref).unwrap(),
            Some(SessionProtectedUnionRow {
                session_ref: observed.session_ref,
                token_object_id: [4; 16],
                token_seq: 3,
                roots: vec![[5; 16], [6; 16]],
            })
        );
    }

    #[test]
    fn takeover_protected_union_restore_preserves_unsent_pending_fold() {
        let (_dir, s) = store();
        let observed = seed_takeover_protected_union(&s, 20);
        let plan = sample_fold_plan();
        s.put_writer_fold_plan(observed.session_ref, &plan, &[])
            .unwrap();
        s.restore_takeover_session_protected_union(&observed, 7, [4; 16], 18, &[[5; 16]])
            .unwrap();
        assert_eq!(
            s.pending_writer_fold_plan(observed.session_ref).unwrap(),
            Some(plan)
        );
        assert!(!s.writer_fold_cas_sent(observed.session_ref).unwrap());
    }

    #[test]
    fn upgrade_resets_server_clock_deadlines_and_preserves_writer_pacing() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(48)).unwrap();
            older.with_conn_fenced(|conn|conn.execute_batch(
                "INSERT INTO lease_state(session_ref,state,renewal_deadline_unix_ms,updated_at) VALUES(zeroblob(16),'active',123456,0)"
            )).unwrap();
        }
        let store = open_before_backup_wipe(&descriptor);
        assert_eq!(
            store
                .get_lease_state([0; 16])
                .unwrap()
                .unwrap()
                .renewal_deadline_unix_ms,
            None
        );
        store.put_writer_schedule([0; 16], 900_000, 500).unwrap();
        drop(store);
        let reopened = open_before_backup_wipe(&descriptor);
        assert_eq!(
            reopened.writer_schedule([0; 16]).unwrap(),
            Some((900_000, 500))
        );
    }

    #[test]
    fn migration_47_removes_dormant_state_and_preserves_live_history() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(47)).unwrap();
            older.with_conn_fenced(|conn| {
                conn.execute_batch("INSERT INTO generations(device_seq,pub_id,commit_hash,manifest_object_id,entry_count,staged_bytes,published,created_at) VALUES(1,randomblob(16),randomblob(32),randomblob(16),1,10,1,10);
                    UPDATE generation_seq_watermark SET reserved_through=2;
                    INSERT INTO generation_retirement_tombstones(device_seq,pub_id,commit_hash,retired_at,cause) VALUES(2,randomblob(16),randomblob(32),20,'superseded');
                    INSERT INTO staging_journal VALUES(randomblob(16),randomblob(16),x'01',0);
                    INSERT INTO dedup_map VALUES(1,randomblob(16),x'01',0);
                    INSERT INTO retired_roots VALUES(randomblob(16),randomblob(32),1);
                    INSERT INTO lease_state(session_ref,state,classification_blob,classification_term,updated_at) VALUES(zeroblob(16),'inactive',x'01',7,0);
                    INSERT INTO dedup_map_chunks VALUES(0,x'1234');")?;
                for n in 0..105 {
                    conn.execute("INSERT INTO restore_unit_runs(run_id,kind,unit_id,generation,command_id,state,owner_outcomes_json,created_at) VALUES(randomblob(16),'session','s',1,randomblob(16),'completed',x'5b5d',?1)", params![n])?;
                }
                Ok(())
            }).unwrap();
        }
        let s = open_before_backup_wipe(&descriptor);
        assert_eq!(s.schema_head().unwrap(), schema_before_backup_wipe());
        assert_eq!(
            s.get_lease_state([0; 16])
                .unwrap()
                .unwrap()
                .classification_term,
            Some(7)
        );
        s.inner.with_conn(|conn| {
            for table in ["staging_journal","dedup_map","retired_roots"] {
                assert!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)", params![table], |r| r.get::<_, bool>(0))?);
            }
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM pragma_table_info('generation_retirement_tombstones') WHERE name LIKE 'landed_%'", [], |r| r.get::<_, u64>(0))?, 0);
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM pragma_table_info('lease_state') WHERE name='classification_blob'", [], |r| r.get::<_, u64>(0))?, 0);
            assert_eq!(conn.query_row("SELECT captured_through FROM generation_seq_watermark", [], |r| r.get::<_, u64>(0))?, 2);
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM generation_retirement_tombstones", [], |r| r.get::<_, u64>(0))?, 1);
            assert_eq!(conn.query_row("SELECT COUNT(*) FROM restore_unit_runs", [], |r| r.get::<_, u64>(0))?, 100);
            assert_eq!(conn.query_row("SELECT chunk_blob FROM dedup_map_chunks WHERE seq=0", [], |r| r.get::<_, Vec<u8>>(0))?, vec![0x12,0x34]);
            Ok(())
        }).unwrap();
        assert_eq!(s.generation_stats().unwrap().staged, 1);
        drop(s);
        assert_eq!(
            open_before_backup_wipe(&descriptor)
                .generation_stats()
                .unwrap()
                .staged,
            1
        );
    }

    #[test]
    fn last_publish_failure_migrates_from_schema_52_and_survives_reopen() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let previous = open_sqlite(&descriptor).unwrap();
            previous.migrate(NS, migrations_before(53)).unwrap();
            previous
                .with_conn(|conn| {
                    let version = conn.query_row(
                        "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace=?1",
                        params![NS],
                        |row| row.get::<_, i64>(0),
                    )?;
                    assert_eq!(version, 52);
                    let exists = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='last_publish_failure')",
                        [],
                        |row| row.get::<_, bool>(0),
                    )?;
                    assert!(!exists);
                    Ok(())
                })
                .unwrap();
        }

        let store = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            store.schema_head().unwrap(),
            EngramStore::binary_schema_head()
        );
        let failure = LastPublishFailureRow {
            generation_seq: 7,
            code: "publish_storage_ceiling_exceeded".into(),
            at: 123,
            used_bytes: Some(456),
            quota_bytes: Some(789),
        };
        store.put_last_publish_failure(&failure).unwrap();
        assert_eq!(store.last_publish_failure().unwrap(), Some(failure.clone()));
        drop(store);

        let reopened = EngramStore::open(&descriptor).unwrap();
        assert_eq!(reopened.last_publish_failure().unwrap(), Some(failure));
        reopened.clear_last_publish_failure().unwrap();
        assert_eq!(reopened.last_publish_failure().unwrap(), None);
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restore_unit_history_bounds_completed_runs_and_keeps_the_pending_run() {
        let (_dir, s) = store();
        for n in 0u32..105 {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            s.create_restore_unit_run(&RestoreUnitRow {
                run_id: id,
                kind: "session".into(),
                unit_id: "s".into(),
                generation: 1,
                command_id: id,
                participant_plan_digest: Some([1; 32]),
                state: "persisted".into(),
                owner_outcomes_json: b"[]".to_vec(),
                created_at: i64::from(n),
            })
            .unwrap();
            if n != 0 {
                s.update_restore_unit_run(id, "completed", b"[]").unwrap();
            }
        }
        s.inner
            .with_conn(|conn| {
                let count: u64 = conn.query_row(
                    "SELECT COUNT(*) FROM restore_unit_runs WHERE state='completed'",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(count, 100);
                Ok(())
            })
            .unwrap();
        assert!(s.restore_unit_run([0; 16]).unwrap().is_some());
    }

    #[test]
    fn newest_published_generation_distinguishes_empty_from_unreadable() {
        let (dir, store) = store();
        assert!(
            store.newest_published_generation().unwrap().is_none(),
            "an empty generations table must report no published head"
        );

        let seq = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x11; 16],
                [0x22; 32],
                [0x33; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        store
            .complete_publication(seq, 1, 1, 1, [0x44; 16])
            .unwrap();
        assert_eq!(
            store
                .newest_published_generation()
                .unwrap()
                .unwrap()
                .device_seq,
            seq,
            "the fixture must expose its populated published head while readable"
        );

        let connection = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        connection
            .execute_batch(
                "ALTER TABLE generations RENAME TO readable_generations;
                 CREATE VIEW generations AS
                 SELECT device_seq FROM readable_generations;",
            )
            .unwrap();
        assert!(
            store.newest_published_generation().is_err(),
            "a failed published-head query must not render as an empty table"
        );
        connection
            .execute_batch(
                "DROP VIEW generations;
                 ALTER TABLE readable_generations RENAME TO generations;",
            )
            .unwrap();

        assert_eq!(
            store
                .newest_published_generation()
                .unwrap()
                .unwrap()
                .device_seq,
            seq,
            "restoring readability must expose the same published head"
        );
    }

    /// The publish path asks for a specific unpublished generation and reports
    /// `nothing_to_publish` when the answer is None. `query_row(..).ok()` made a
    /// failed read answer exactly like a drained backlog, so a locked or damaged
    /// database would have stopped backups while every surface stayed normal.
    ///
    /// Both arms run against ONE fixture so the only variable is readability:
    /// the row is present throughout, and only the read is broken and restored.
    #[test]
    fn unpublished_generation_distinguishes_absent_from_unreadable() {
        let (dir, store) = store();
        let seq = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0xA1; 16],
                [0xA2; 32],
                [0xA3; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();

        assert_eq!(
            store
                .unpublished_generation(Some(seq))
                .unwrap()
                .unwrap()
                .device_seq,
            seq,
            "the staged generation must be visible while the table is readable"
        );
        assert!(
            store
                .unpublished_generation(Some(seq + 1))
                .unwrap()
                .is_none(),
            "a genuinely absent generation is None, which is what nothing_to_publish means"
        );

        // Same shape as the published-head test above: the table is renamed
        // behind a view missing the selected columns, so the query errors rather
        // than returning zero rows. The generation itself is untouched.
        let connection = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        connection
            .execute_batch(
                "ALTER TABLE generations RENAME TO readable_generations;
                 CREATE VIEW generations AS
                 SELECT device_seq FROM readable_generations;",
            )
            .unwrap();
        assert!(
            store.unpublished_generation(Some(seq)).is_err(),
            "an unreadable ledger must surface as an error, never as an empty backlog"
        );
        assert!(
            store.unpublished_generation(None).is_err(),
            "the newest-first lookup the drain uses must refuse identically"
        );
        connection
            .execute_batch(
                "DROP VIEW generations;
                 ALTER TABLE readable_generations RENAME TO generations;",
            )
            .unwrap();

        assert_eq!(
            store
                .unpublished_generation(Some(seq))
                .unwrap()
                .unwrap()
                .device_seq,
            seq,
            "restoring readability must expose the same staged generation"
        );
    }

    #[test]
    fn generation_ledger_monotonic_seq() {
        let (_dir, s) = store();
        assert!(s.generation(None).unwrap().is_none());
        let seq1 = s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                [1; 16],
                [0xA1; 32],
                [0xB1; 16],
                0,
                ChunkPolicy::ContentDefined,
                3,
                1000,
                &[],
                None,
            )
            .unwrap();
        let seq2 = s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                [2; 16],
                [0xA2; 32],
                [0xB2; 16],
                1,
                ChunkPolicy::Fixed256K,
                3,
                1000,
                &[],
                None,
            )
            .unwrap();
        assert!(seq2 > seq1, "device_seq must advance");
        let row = s.generation(None).unwrap().unwrap();
        assert_eq!(row.device_seq, seq2);
        assert_eq!(row.commit_hash, [0xA2; 32]);
        assert!(!row.published);
        assert_eq!(s.generation(Some(seq1)).unwrap().unwrap().key_epoch, 0);
        assert_eq!(
            s.generation(Some(seq1)).unwrap().unwrap().chunk_policy,
            ChunkPolicy::ContentDefined
        );
        assert_eq!(s.generation(Some(seq2)).unwrap().unwrap().key_epoch, 1);
        assert_eq!(
            s.generation(Some(seq2)).unwrap().unwrap().chunk_policy,
            ChunkPolicy::Fixed256K
        );
        assert_eq!(
            s.unpublished_generation(None).unwrap().unwrap().device_seq,
            seq2
        );
        assert_eq!(
            s.generation_stats().unwrap(),
            GenerationStats {
                staged: 2,
                staged_unpublished: 2,
                last_published: None,
                last_publish_unix: None,
            }
        );
        s.complete_publication(seq1, 0, 0, 2, [0xC1; 16]).unwrap();
        assert_eq!(
            s.publication_head_before(seq2).unwrap().unwrap().device_seq,
            seq1
        );
        let stats = s.generation_stats().unwrap();
        assert_eq!(stats.staged, 2);
        assert_eq!(stats.staged_unpublished, 1);
        assert_eq!(stats.last_published, Some(seq1));
        // Completing the publication stamped its publish time in the same
        // transaction; never-published reads None, published reads a real
        // timestamp.
        let published_at = stats
            .last_publish_unix
            .expect("a completed publication has a publish time");
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            now_unix.saturating_sub(published_at) <= 60,
            "publish time must be approximately now, got {published_at} vs {now_unix}"
        );
        assert!(s.unpublished_generation(Some(seq1)).unwrap().is_none());
        // Duplicate pub_id refused (one generation per publication).
        assert!(s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                [2; 16],
                [0xA3; 32],
                [0xB3; 16],
                1,
                ChunkPolicy::Fixed256K,
                1,
                1,
                &[],
                None,
            )
            .is_err());
    }

    #[test]
    fn capture_skip_with_a_cause_from_a_newer_build_still_decodes() {
        // A rollback must still read generations a newer build captured: one
        // unknown cause word must not make the whole generation row unreadable.
        let row = br#"[{"entry_id":"repo/aa/tree/bb","cause":"some_future_cause","reason":"r"}]"#;
        let skips = super::decode_capture_skips(row.to_vec()).unwrap();
        assert_eq!(skips[0].cause, GenerationCaptureSkipCause::Unrecognized);
        assert_eq!(skips[0].entry_id, "repo/aa/tree/bb");
    }

    #[test]
    fn generation_capture_skips_distinguish_legacy_clean_and_structural_causes() {
        let (dir, store) = store();
        let clean = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x11; 16],
                [0x12; 32],
                [0x13; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .generation(Some(clean))
                .unwrap()
                .unwrap()
                .capture_skips,
            Some(vec![]),
            "a current clean capture must persist a measured empty list"
        );

        let expected = vec![
            GenerationCaptureSkip {
                entry_id: "alpha/export".into(),
                repo_limit: None,
                cause: GenerationCaptureSkipCause::UnimplementedMechanism,
                reason: "owner-export capture is unimplemented".into(),
            },
            GenerationCaptureSkip {
                entry_id: "alpha/local".into(),
                repo_limit: None,
                cause: GenerationCaptureSkipCause::ExcludedRootSymlink,
                reason: "device-local root was a symlink".into(),
            },
            GenerationCaptureSkip {
                entry_id: "alpha/tree".into(),
                repo_limit: None,
                cause: GenerationCaptureSkipCause::NonRegularFilesystemEntry,
                reason: "events.fifo has no restorable file content".into(),
            },
            GenerationCaptureSkip {
                entry_id: "repo/aa/tree/bb".into(),
                cause: GenerationCaptureSkipCause::RepoOverBackupLimit,
                reason: "Repo folder checkout/docs wasn't backed up".into(),
                repo_limit: Some(RepoBackupLimitSkip {
                    checkout_path: "/projects/checkout".into(),
                    included_path: "docs".into(),
                    projected_objects: 73_253,
                    limit: 65_484,
                    carried: true,
                }),
            },
        ];
        let skipped = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x21; 16],
                [0x22; 32],
                [0x23; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &expected,
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .generation(Some(skipped))
                .unwrap()
                .unwrap()
                .capture_skips,
            Some(expected.clone())
        );

        store
            .inner
            .with_conn_fenced(|conn| {
                // Omitting `capture_skips_json` reproduces a row written by an older
                // binary; NULL must remain unknown, not default measured-clean.
                conn.execute(
                    "INSERT INTO generations
                     (pub_id, commit_hash, manifest_object_id, key_epoch, entry_count,
                      staged_bytes, published, created_at)
                     VALUES (?1, ?2, ?3, 0, 1, 1, 0, 7)",
                    params![[0x31u8; 16], [0x32u8; 32], [0x33u8; 16]],
                )?;
                Ok(())
            })
            .unwrap();
        let legacy = store.generation(None).unwrap().unwrap();
        assert_eq!(legacy.capture_skips, None);

        drop(store);
        let reopened = EngramStore::open(&StorageDescriptor {
            module_id: "engram-test".to_string(),
            storage_namespace: "engram".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().to_string(),
            },
        })
        .unwrap();
        assert_eq!(
            reopened
                .generation(Some(skipped))
                .unwrap()
                .unwrap()
                .capture_skips,
            Some(expected),
            "skip evidence must survive closing and reopening the store"
        );
        assert_eq!(
            reopened.generation(None).unwrap().unwrap().capture_skips,
            None,
            "reopening must not rewrite a legacy unknown as clean"
        );
    }

    #[test]
    fn generation_closure_accounting_distinguishes_unmeasured_zero_and_measured() {
        let (_dir, store) = store();
        assert_eq!(
            store.schema_head().unwrap(),
            EngramStore::binary_schema_head()
        );
        let columns = store
            .inner
            .with_conn(|connection| {
                let mut statement = connection.prepare("PRAGMA table_info(generations)")?;
                let names = statement
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(names)
            })
            .unwrap();
        assert!(columns.contains(&"generation_closure_objects".to_string()));
        assert!(columns.contains(&"generation_closure_entries_json".to_string()));
        assert!(columns.contains(&"reused_objects".to_string()));
        assert!(columns.contains(&"new_objects".to_string()));
        assert!(columns.contains(&"new_bytes".to_string()));
        assert!(columns.contains(&"generation_entry_new_json".to_string()));
        assert!(columns
            .iter()
            .filter(|column| column.as_str() != "manifest_object_id")
            .all(|column| !column.starts_with("manifest_")));

        // Legacy path (and any binary predating the accounting) leaves NULL.
        let legacy = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x41; 16],
                [0x42; 32],
                [0x43; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        let row = store.generation(Some(legacy)).unwrap().unwrap();
        assert_eq!(row.generation_closure_objects, None);
        assert_eq!(row.generation_closure_entries, None);
        assert_eq!(row.new_objects, None);
        assert_eq!(row.new_bytes, None);
        assert_eq!(row.entry_new, None);

        // A measured generation with no entries is a real zero, not unknown.
        let empty = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x51; 16],
                [0x52; 32],
                [0x53; 16],
                0,
                ChunkPolicy::ContentDefined,
                0,
                1,
                &[],
                Some(&GenerationClosureAccounting {
                    objects: 0,
                    entry_objects: BTreeMap::new(),
                    reused_objects: 0,
                    entry_new: None,
                    new_objects: None,
                    new_bytes: None,
                }),
            )
            .unwrap();
        let row = store.generation(Some(empty)).unwrap().unwrap();
        assert_eq!(row.generation_closure_objects, Some(0));
        assert_eq!(row.generation_closure_entries, Some(BTreeMap::new()));
        assert_eq!(row.reused_objects, Some(0));

        let entry_references = BTreeMap::from([
            ("alpha/tree".to_string(), 7u64),
            ("beta/db".to_string(), 3u64),
        ]);
        let entry_new_accounting = BTreeMap::from([
            (
                "alpha/tree".to_string(),
                GenerationEntryNew {
                    new_objects: 6,
                    new_bytes: 600,
                },
            ),
            (
                "beta/db".to_string(),
                GenerationEntryNew {
                    new_objects: 0,
                    new_bytes: 0,
                },
            ),
        ]);
        let measured = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x61; 16],
                [0x62; 32],
                [0x63; 16],
                0,
                ChunkPolicy::ContentDefined,
                2,
                1,
                &[],
                Some(&GenerationClosureAccounting {
                    objects: 10,
                    entry_objects: entry_references.clone(),
                    reused_objects: 4,
                    entry_new: Some(entry_new_accounting.clone()),
                    new_objects: None,
                    new_bytes: None,
                }),
            )
            .unwrap();
        assert_eq!(
            store.schema_head().unwrap(),
            EngramStore::binary_schema_head()
        );
        let row = store.generation(Some(measured)).unwrap().unwrap();
        assert_eq!(row.generation_closure_objects, Some(10));
        assert_eq!(
            row.generation_closure_entries,
            Some(entry_references.clone())
        );
        assert_eq!(row.reused_objects, Some(4));
        assert_eq!(row.new_objects, Some(6));
        assert_eq!(row.new_bytes, Some(600));
        assert_eq!(row.entry_new, Some(entry_new_accounting.clone()));
        // The listing paths used by backup.status must carry the same values.
        let unpublished = store.list_unpublished_generations().unwrap();
        let row = unpublished
            .iter()
            .find(|row| row.device_seq == measured)
            .unwrap();
        assert_eq!(row.generation_closure_objects, Some(10));
        assert_eq!(row.generation_closure_entries, Some(entry_references));
        assert_eq!(row.reused_objects, Some(4));
        assert_eq!(row.new_objects, Some(6));
        assert_eq!(row.new_bytes, Some(600));
        assert_eq!(row.entry_new, Some(entry_new_accounting));
    }

    #[test]
    fn generations_recorded_before_migration_41_read_new_objects_and_bytes_as_none() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        // A store at schema version 40 before migration 41.
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(41)).unwrap();
            older
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "INSERT INTO generations
                         (device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                          entry_count, staged_bytes, published, created_at)
                         VALUES (1, ?1, ?2, ?3, 0, 'cdc', 1, 100, 1, 1000)",
                        params![[0x11u8; 16], [0x22u8; 32], [0x33u8; 16]],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        let store = open_before_backup_wipe(&descriptor);
        assert_eq!(store.schema_head().unwrap(), schema_before_backup_wipe());
        let row = store.generation(Some(1)).unwrap().unwrap();
        assert_eq!(row.new_objects, None);
        assert_eq!(row.new_bytes, None);
        assert_eq!(row.entry_new, None);
    }

    /// Waiting for an unfinished backup wipe is not a capture failure: the
    /// capture staged, so the attempt latches with no strike, as a draining
    /// wipe does.
    #[test]
    fn pending_backup_wipe_publish_adds_no_capture_strike() {
        let (_dir, store) = store();
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                None,
                None,
                None,
                CaptureCaller::Scheduler,
            )
            .unwrap();
        assert_eq!(
            store
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            1
        );
        store
            .record_capture_attempt_with_cost(
                Some(BACKUP_WIPE_PENDING_PUBLISH_CODE),
                None,
                None,
                None,
                CaptureCaller::Scheduler,
            )
            .unwrap();
        let attempt = store.capture_attempt().unwrap().unwrap();
        assert_eq!(attempt.consecutive_failures, 0);
        assert_eq!(
            attempt.outcome_code.as_deref(),
            Some(BACKUP_WIPE_PENDING_PUBLISH_CODE)
        );
    }

    /// An unfinished wipe journal holds publication back until it completes,
    /// and keeping local state after the cloud wipe leaves local rows intact.
    #[test]
    fn backup_wipe_journal_gates_publication_and_can_keep_local_rows() {
        let (_dir, store) = store();
        assert!(!store.backup_wipe_unfinished().unwrap());
        let account = [0x51; 16];
        store.prepare_backup_wipe(account, b"act", false).unwrap();
        assert!(store.backup_wipe_unfinished().unwrap());
        let generation = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x41; 16],
                [0x42; 32],
                [0x43; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        let mut journal = store.backup_wipe_journal().unwrap().unwrap();
        store.advance_backup_wipe(&journal, None).unwrap();
        journal.phase = "cloud_complete".into();
        store.keep_local_after_backup_wipe(&journal).unwrap();
        journal.phase = "local_cleared".into();
        assert!(store.backup_wipe_unfinished().unwrap());
        assert!(store.generation(Some(generation)).unwrap().is_some());
        store.advance_backup_wipe(&journal, Some("{}")).unwrap();
        assert!(!store.backup_wipe_unfinished().unwrap());
        assert!(store.generation(Some(generation)).unwrap().is_some());
    }

    #[test]
    fn capture_attempt_cost_distinguishes_absence_zero_and_publication_recovery() {
        let (_dir, store) = store();
        assert!(store.capture_attempt().unwrap().is_none());

        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("unmeasured"),
                None,
                None,
                CaptureCaller::Scheduler,
            )
            .unwrap();
        let unmeasured = store.capture_attempt().unwrap().unwrap();
        assert_eq!(unmeasured.measured_attempts, 0);
        assert_eq!(unmeasured.streak_bytes_read, None);
        assert_eq!(unmeasured.streak_bytes_written, None);

        let environment = [0x31; 32];
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("measured zero"),
                Some(CaptureAttemptCost {
                    bytes_read: 0,
                    bytes_written: 0,
                }),
                Some(environment),
                CaptureCaller::Scheduler,
            )
            .unwrap();
        let measured_zero = store.capture_attempt().unwrap().unwrap();
        assert_eq!(measured_zero.measured_attempts, 1);
        assert_eq!(measured_zero.streak_bytes_read, Some(0));
        assert_eq!(measured_zero.streak_bytes_written, Some(0));
        assert_eq!(measured_zero.attempt_environment, Some(environment));

        let generation = store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [0x41; 16],
                [0x42; 32],
                [0x43; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        store
            .complete_publication(generation, 1, 1, 1, [0x44; 16])
            .unwrap();
        let recovered = store.capture_attempt().unwrap().unwrap();
        assert_eq!(recovered.consecutive_failures, 0);
        assert!(recovered.recovered_at.is_some());
        assert_eq!(
            recovered.recovery_reason.as_deref(),
            Some("staged_generation_published")
        );
        assert_eq!(
            recovered.outcome_code.as_deref(),
            Some("capture_failed"),
            "publication recovery must not be relabelled as a capture success"
        );
    }

    /// The caller column as it is actually stored, read straight out of the row
    /// rather than through the typed accessor, so a test cannot pass on a value
    /// the parse step invented.
    fn stored_capture_caller(store: &EngramStore) -> String {
        store
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT caller FROM capture_attempt_latch WHERE id = 1",
                    [],
                    |row| row.get::<_, String>(0),
                )
            })
            .unwrap()
    }

    /// The migration chain as it stood before `version` was added: what an older
    /// binary's store looks like on disk.
    fn migrations_before(version: u32) -> &'static [Migration] {
        let end = MIGRATIONS
            .iter()
            .position(|migration| migration.version == version)
            .expect("the chain must carry the version under test");
        &MIGRATIONS[..end]
    }

    /// Open with every migration before 58, the backup-plane wipe. Upgrade
    /// tests of earlier migrations seed backup and session rows and then read
    /// them back, which the wipe would delete before they could look.
    fn open_before_backup_wipe(descriptor: &StorageDescriptor) -> EngramStore {
        EngramStore::open_with_chain(descriptor, migrations_before(58)).unwrap()
    }

    fn schema_before_backup_wipe() -> u64 {
        u64::from(migrations_before(58).last().unwrap().version)
    }

    /// Put one row in every module table, whatever its columns. CHECK
    /// constraints are suspended so placeholder values fit any column, and
    /// every BLOB is the same zero id so the cut tables' references to
    /// `session_cuts` resolve.
    fn seed_every_table(conn: &rusqlite::Connection) -> Result<(), rusqlite::Error> {
        conn.execute_batch("PRAGMA ignore_check_constraints=ON;")?;
        let mut tables = module_tables(conn)?;
        tables.sort_by_key(|table| table != "session_cuts");
        for table in &tables {
            let mut statement =
                conn.prepare("SELECT name, type FROM pragma_table_info(?1) ORDER BY cid")?;
            let columns = statement
                .query_map(params![table], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let names = columns
                .iter()
                .map(|(name, _)| format!("\"{name}\""))
                .collect::<Vec<_>>()
                .join(",");
            let values = columns
                .iter()
                .map(|(_, kind)| match kind.to_ascii_uppercase().as_str() {
                    "INTEGER" | "INT" => "1",
                    "REAL" => "1.0",
                    "TEXT" => "'x'",
                    _ => "zeroblob(16)",
                })
                .collect::<Vec<_>>()
                .join(",");
            conn.execute(
                &format!("INSERT OR IGNORE INTO \"{table}\"({names}) VALUES({values})"),
                [],
            )?;
        }
        conn.execute_batch("PRAGMA ignore_check_constraints=OFF;")?;
        Ok(())
    }

    fn table_rows(
        conn: &rusqlite::Connection,
        table: &str,
    ) -> Result<Vec<Vec<rusqlite::types::Value>>, rusqlite::Error> {
        let mut statement = conn.prepare(&format!("SELECT * FROM \"{table}\""))?;
        let width = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                (0..width)
                    .map(|index| row.get::<_, rusqlite::types::Value>(index))
                    .collect::<Result<Vec<_>, _>>()
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The test's expected daemon backup wipe inventory is written separately
    /// from the constants the wipe uses so it can detect incorrect deletions:
    /// enrollment and key-rotation intents, the restore journal, verify state
    /// and account markers are kept; everything else in the store is backup
    /// or session state and is emptied.
    const KEPT_BY_BACKUP_WIPE: [&str; 13] = [
        "capture_attempt_latch",
        "cloud_state",
        "enrollment_challenges",
        "enrollment_intents",
        "generation_seq_watermark",
        "pending_enrollment",
        "pending_purge",
        "pending_recovery_confirm",
        "restore_journal",
        "restore_run_details",
        "restore_unit_runs",
        "rotation_wal",
        "scheduled_verify_runs",
    ];

    #[test]
    fn migration_58_wipes_the_backup_plane_and_keeps_the_rest_of_the_inventory() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        let mut kept_before = BTreeMap::new();
        let seeded;
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(58)).unwrap();
            seeded = older
                .with_conn_fenced(|conn| {
                    seed_every_table(conn)?;
                    conn.execute(
                        "UPDATE generation_seq_watermark SET reserved_through=9, captured_through=8, enrollment_generation=3",
                        [],
                    )?;
                    let tables = module_tables(conn)?;
                    for table in &tables {
                        assert!(!table_rows(conn, table)?.is_empty(), "{table} was not seeded");
                        if KEPT_BY_BACKUP_WIPE.contains(&table.as_str())
                            && table != "generation_seq_watermark"
                        {
                            kept_before.insert(table.clone(), table_rows(conn, table)?);
                        }
                    }
                    Ok(tables)
                })
                .unwrap();
        }
        // The v3 session tables the session writer clears per container are
        // part of the seeded inventory.
        for table in [
            "session_upload_receipts_v3",
            "session_activity_v3",
            "session_cas_intents_v3",
        ] {
            assert!(seeded.iter().any(|seeded| seeded == table), "{table}");
        }

        let s = EngramStore::open(&descriptor).unwrap();
        s.inner
            .with_conn(|conn| {
                for table in module_tables(conn)? {
                    let rows = table_rows(conn, &table)?;
                    if let Some(before) = kept_before.get(&table) {
                        assert_eq!(&rows, before, "kept table {table} changed");
                    } else if !KEPT_BY_BACKUP_WIPE.contains(&table.as_str()) {
                        assert!(rows.is_empty(), "{table} survived the backup wipe");
                    }
                }
                let watermark = conn.query_row(
                    "SELECT reserved_through, captured_through, enrollment_generation FROM generation_seq_watermark WHERE id=1",
                    [],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
                )?;
                assert_eq!(watermark, (0, 0, 3), "ranks restart; the enrolment fence does not");
                Ok(())
            })
            .unwrap();
        // The emptied cloud journal admits seq 0 first, and its first
        // generation is rank 1.
        assert_eq!(s.journal_cursor().unwrap(), (0, [0; 16]));
        let reservation = s.reserve_generation().unwrap();
        assert_eq!(reservation.device_seq(), 1);
        assert_eq!(reservation.parent_commit_hash(), None);
        drop(s);

        // The wipe ran once: the rank reserved after it survives the next open.
        let reopened = EngramStore::open(&descriptor).unwrap();
        reopened
            .inner
            .with_conn(|conn| {
                assert_eq!(
                    conn.query_row(
                        "SELECT reserved_through FROM generation_seq_watermark WHERE id=1",
                        [],
                        |row| row.get::<_, i64>(0),
                    )?,
                    1
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn backup_wipe_clears_every_session_authority_v3_table() {
        let (_dir, s) = store();
        let session = [7; 16];
        s.put_session_cas_intent_v3(session, b"request").unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO session_upload_receipts_v3(session_ref,batch_id,object_id,receipt) VALUES(?1,?2,?3,?4)",
                    params![session, [1u8; 16], [2u8; 16], [3u8; 16]],
                )?;
                conn.execute(
                    "INSERT INTO session_activity_v3(session_ref,written_at_ms) VALUES(?1,5)",
                    params![session],
                )?;
                Ok(())
            })
            .unwrap();
        s.put_pending_purge(PendingPurge {
            account_id: [4; 16],
        })
        .unwrap();

        s.wipe_backup_plane().unwrap();

        s.inner
            .with_conn(|conn| {
                for table in [
                    "session_upload_receipts_v3",
                    "session_activity_v3",
                    "session_cas_intents_v3",
                ] {
                    assert!(table_rows(conn, table)?.is_empty(), "{table}");
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(s.session_written_at_v3(session).unwrap(), None);
        assert!(s.pending_purge().unwrap().is_some());
    }

    #[test]
    fn backup_wipe_derives_session_tables_and_refuses_an_unclassified_table() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TABLE later_session_state(session_ref BLOB PRIMARY KEY, n INTEGER) STRICT;
                     INSERT INTO later_session_state VALUES(zeroblob(16), 1);",
                )
            })
            .unwrap();
        s.wipe_backup_plane().unwrap();
        s.inner
            .with_conn(|conn| {
                assert!(table_rows(conn, "later_session_state")?.is_empty());
                Ok(())
            })
            .unwrap();

        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TABLE later_unclassified(n INTEGER) STRICT;
                     INSERT INTO later_unclassified VALUES(1);",
                )
            })
            .unwrap();
        assert!(matches!(
            s.wipe_backup_plane(),
            Err(EngramStoreError::Conflict(StoreConflict {
                reason: "backup_wipe_unclassified_table"
            }))
        ));
    }
    #[test]
    fn each_capture_attempt_persists_the_caller_that_started_it() {
        let (_dir, store) = store();

        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("publishing"),
                None,
                None,
                CaptureCaller::Scheduler,
            )
            .unwrap();
        assert_eq!(stored_capture_caller(&store), "scheduler");
        assert_eq!(
            store.capture_attempt().unwrap().unwrap().caller,
            CaptureCaller::Scheduler
        );

        // The same outcome from the management surface must be distinguishable
        // from the one above: that difference is the whole point of the column,
        // because only the scheduler's attempts are governed by the ceiling.
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("publishing"),
                Some(CaptureAttemptCost {
                    bytes_read: 7,
                    bytes_written: 3,
                }),
                Some([0x51; 32]),
                CaptureCaller::Management,
            )
            .unwrap();
        assert_eq!(stored_capture_caller(&store), "management");
        let row = store.capture_attempt().unwrap().unwrap();
        assert_eq!(row.caller, CaptureCaller::Management);
        assert_eq!(
            row.consecutive_failures, 2,
            "the caller is metadata on the record; it must not change how the streak counts"
        );

        store
            .record_capture_attempt_with_cost(None, None, None, None, CaptureCaller::Scheduler)
            .unwrap();
        let succeeded = store.capture_attempt().unwrap().unwrap();
        assert_eq!(
            succeeded.caller,
            CaptureCaller::Scheduler,
            "a success carries its caller too, or the row can only attribute failures"
        );
        assert_eq!(succeeded.consecutive_failures, 0);
    }

    /// An idle attempt is not a strike and not a success. Two real failures
    /// followed by an idle tick must still read as two failures, so a run of
    /// genuine faults cannot be hidden by the loop having nothing to do
    /// between them, and the next real failure continues the same streak.
    #[test]
    fn an_idle_capture_neither_adds_nor_clears_a_failure_streak() {
        let (_dir, store) = store();
        for _ in 0..3 {
            store
                .record_capture_attempt_with_cost(
                    Some(NOTHING_TO_CAPTURE_CODE),
                    Some("no catalog"),
                    None,
                    Some([0x61; 32]),
                    CaptureCaller::Scheduler,
                )
                .unwrap();
        }
        let idle_only = store.capture_attempt().unwrap().unwrap();
        assert_eq!(
            idle_only.consecutive_failures, 0,
            "idle ticks on a machine with nothing to capture must not build a streak"
        );
        assert_eq!(idle_only.streak_started_at, None);
        assert_eq!(idle_only.attempt_environment, None);

        let environment = [0x62; 32];
        for detail in ["first", "second"] {
            store
                .record_capture_attempt_with_cost(
                    Some("capture_failed"),
                    Some(detail),
                    Some(CaptureAttemptCost {
                        bytes_read: 10,
                        bytes_written: 20,
                    }),
                    Some(environment),
                    CaptureCaller::Scheduler,
                )
                .unwrap();
        }
        let failing = store.capture_attempt().unwrap().unwrap();
        assert_eq!(failing.consecutive_failures, 2);

        store
            .record_capture_attempt_with_cost(
                Some(NOTHING_TO_CAPTURE_CODE),
                Some("no catalog"),
                Some(CaptureAttemptCost {
                    bytes_read: 0,
                    bytes_written: 0,
                }),
                Some(environment),
                CaptureCaller::Scheduler,
            )
            .unwrap();
        let after_idle = store.capture_attempt().unwrap().unwrap();
        assert_eq!(
            after_idle.outcome_code.as_deref(),
            Some(NOTHING_TO_CAPTURE_CODE),
            "the idle attempt is still recorded: its time proves the loop is running"
        );
        assert_eq!(
            after_idle.consecutive_failures, 2,
            "an idle tick must neither add a strike nor clear the real ones"
        );
        assert_eq!(after_idle.streak_started_at, failing.streak_started_at);
        assert_eq!(after_idle.measured_attempts, failing.measured_attempts);
        assert_eq!(after_idle.streak_bytes_read, failing.streak_bytes_read);
        assert_eq!(
            after_idle.streak_bytes_written,
            failing.streak_bytes_written
        );
        assert_eq!(
            after_idle.attempt_environment, None,
            "an idle attempt is not evidence that an environment is failing"
        );

        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("third"),
                None,
                Some(environment),
                CaptureCaller::Scheduler,
            )
            .unwrap();
        let resumed = store.capture_attempt().unwrap().unwrap();
        assert_eq!(
            resumed.consecutive_failures, 3,
            "the next real failure continues the streak the idle tick passed through"
        );
        assert_eq!(resumed.streak_started_at, failing.streak_started_at);
        assert_eq!(resumed.attempt_environment, Some(environment));
    }

    #[test]
    fn a_capture_attempt_recorded_before_the_caller_column_reads_as_unknown() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        // A store as an older binary left it: the latch carrying a failure streak
        // that no caller was ever recorded for.
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(37)).unwrap();
            older
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "INSERT INTO capture_attempt_latch
                             (id, outcome_code, detail, attempted_at, consecutive_failures)
                         VALUES (1, 'stale_dedup_plan', 'publishing', 1700000000, 5)",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        let store = EngramStore::open(&descriptor).unwrap();
        let row = store.capture_attempt().unwrap().unwrap();
        assert_eq!(
            row.consecutive_failures, 5,
            "the migration must carry the existing streak forward"
        );
        assert_eq!(
            row.caller,
            CaptureCaller::Unknown,
            "a streak recorded before the caller column must read as unattributed; \
             naming a caller here invents the answer the column exists to supply"
        );
        assert_eq!(
            stored_capture_caller(&store),
            "unknown",
            "the backfill must write an honest absence, not a plausible caller"
        );

        // A caller value only a newer binary knows is not rounded down to one
        // this binary happens to recognize.
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE capture_attempt_latch SET caller = 'fleet_sweep' WHERE id = 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.capture_attempt().unwrap().unwrap().caller,
            CaptureCaller::Unknown
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn descriptor_rejection_latch_counts_attempts_and_keeps_generation_position() {
        let (_dir, s) = store();
        assert_eq!(s.descriptor_rejection_status().unwrap(), None);

        s.record_descriptor_rejection(&[
            ("beta".into(), "descriptor rejected: eof".into()),
            ("gamma".into(), "descriptor metadata unreadable".into()),
        ])
        .unwrap();
        let first = s.descriptor_rejection_status().unwrap().unwrap();
        assert_eq!(first.count, 1);
        assert_eq!(first.rejected_generation, None);
        assert_eq!(first.newest_generation, None);
        assert!(first.active());
        assert_eq!(
            first.modules,
            vec![
                DescriptorRejectionModule {
                    module_id: "beta".into(),
                    reason: "descriptor rejected: eof".into(),
                },
                DescriptorRejectionModule {
                    module_id: "gamma".into(),
                    reason: "descriptor metadata unreadable".into(),
                },
            ]
        );

        let generation = s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                [0x31; 16],
                [0x32; 32],
                [0x33; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        s.record_descriptor_rejection(&[("delta".into(), "descriptor rejected: shape".into())])
            .unwrap();
        let second = s.descriptor_rejection_status().unwrap().unwrap();
        assert_eq!(second.count, 2);
        assert_eq!(second.rejected_generation, Some(generation));
        assert_eq!(second.newest_generation, Some(generation));
        assert_eq!(
            second.modules,
            vec![DescriptorRejectionModule {
                module_id: "delta".into(),
                reason: "descriptor rejected: shape".into(),
            }]
        );
    }

    #[test]
    fn migration_22_leaves_a_legacy_store_without_a_rejection_latch() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "DROP TABLE descriptor_rejection_modules;
                     DROP TABLE descriptor_rejection_latch;",
                )?;
                for version in [22, 52] {
                    let migration = MIGRATIONS
                        .iter()
                        .find(|migration| migration.version == version)
                        .expect("descriptor rejection migration");
                    conn.execute_batch(migration.statements)?;
                }
                Ok(())
            })
            .unwrap();

        assert_eq!(s.descriptor_rejection_status().unwrap(), None);
    }

    /// A refusal latched by an older build reads back, after the rename, as
    /// the same rejection with the same count, time and position.
    #[test]
    fn migration_52_keeps_a_legacy_refusal_as_a_rejection() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "DROP TABLE descriptor_rejection_modules;
                     DROP TABLE descriptor_rejection_latch;",
                )?;
                let legacy = MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 22)
                    .unwrap();
                conn.execute_batch(legacy.statements)?;
                conn.execute_batch(
                    "INSERT INTO capture_refusal_latch
                         (id, refusal_count, last_refused_at, generation_before_refusal)
                     VALUES (1, 3, 1700000000, NULL);
                     INSERT INTO capture_refusal_modules(module_id, reason)
                     VALUES ('models', 'descriptor rejected: Malformed');",
                )?;
                let rename = MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 52)
                    .unwrap();
                conn.execute_batch(rename.statements)?;
                Ok(())
            })
            .unwrap();

        let status = s.descriptor_rejection_status().unwrap().unwrap();
        assert_eq!(status.count, 3);
        assert_eq!(status.last_rejected_at, 1_700_000_000);
        assert_eq!(status.rejected_generation, None);
        assert_eq!(
            status.modules,
            vec![DescriptorRejectionModule {
                module_id: "models".into(),
                reason: "descriptor rejected: Malformed".into(),
            }]
        );
    }

    #[test]
    fn generation_watermark_migration_uses_vacuumed_autoincrement_high_water() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(20)).unwrap();
            older.with_conn_fenced(|conn| {
                for fill in 1u8..=3 {
                    conn.execute("INSERT INTO generations(pub_id,commit_hash,manifest_object_id,entry_count,staged_bytes,published,created_at) VALUES(?1,?2,?3,1,1,0,1)", params![[fill;16],[fill;32],[fill.wrapping_add(16);16]])?;
                }
                conn.execute("DELETE FROM generations WHERE device_seq=3", [])?;
                Ok(())
            }).unwrap();
            older
                .with_conn(|conn| conn.execute_batch("VACUUM"))
                .unwrap();
        }
        let s = open_before_backup_wipe(&descriptor);
        let reservation = s.reserve_generation().unwrap();
        assert_eq!(
            reservation.device_seq(),
            4,
            "migration must floor allocation on the deleted AUTOINCREMENT identity"
        );
        assert_eq!(
            reservation.parent_commit_hash(),
            None,
            "an unpublished row cannot be a signed cloud parent"
        );
        let seq = s
            .record_generation_full(
                reservation,
                [4; 16],
                [4; 32],
                [20; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        assert_eq!(seq, 4);
        assert_eq!(s.generation(Some(4)).unwrap().unwrap().device_seq, 4);
    }

    #[test]
    fn page_db_slab_death_times_follow_published_head_lifecycle() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(55)).unwrap();
        }
        let s = EngramStore::open(&descriptor).unwrap();
        assert!(s.page_db_death_times("a").unwrap().is_empty());
        let publish = |time, a: &[[u8; 16]], b: &[[u8; 16]]| {
            let seq = s
                .record_generation_full(
                    s.reserve_generation().unwrap(),
                    [time as u8; 16],
                    [time as u8; 32],
                    [time as u8; 16],
                    0,
                    ChunkPolicy::ContentDefined,
                    2,
                    0,
                    &[],
                    None,
                )
                .unwrap();
            s.complete_publication_with_page_db_deaths(
                seq,
                0,
                0,
                seq,
                [1; 16],
                Some(&PageDbHeadDeaths {
                    entries: ["a".to_string(), "b".to_string()].into(),
                    captured: [("a", a), ("b", b)]
                        .into_iter()
                        .map(|(entry, slabs)| PageDbSlabDeaths {
                            entry_id: entry.into(),
                            capture_time_ms: time,
                            dead_slabs: slabs.iter().copied().collect(),
                        })
                        .collect(),
                }),
            )
            .unwrap();
        };
        publish(10, &[], &[]);
        assert!(s.page_db_death_times("a").unwrap().is_empty());
        // A slot first dies in slab 1; the same slab id in another entry is independent.
        publish(20, &[[1; 16]], &[[1; 16]]);
        assert_eq!(s.page_db_death_times("a").unwrap(), [([1; 16], 20)].into());
        publish(30, &[[1; 16], [2; 16]], &[[1; 16]]);
        assert_eq!(
            s.page_db_death_times("a").unwrap(),
            [([1; 16], 20), ([2; 16], 30)].into()
        );
        // Slab 1 leaves the head; slab 2 remains dead and keeps its first observation.
        publish(40, &[[2; 16]], &[[1; 16]]);
        assert_eq!(s.page_db_death_times("a").unwrap(), [([2; 16], 30)].into());
        // Every slot of slab 2 is live again, so it has no death record.
        publish(50, &[], &[[1; 16]]);
        assert!(s.page_db_death_times("a").unwrap().is_empty());
        assert_eq!(s.page_db_death_times("b").unwrap(), [([1; 16], 20)].into());
        // A later death starts a fresh window, rather than reviving the old age.
        publish(60, &[[2; 16]], &[]);
        assert_eq!(s.page_db_death_times("a").unwrap(), [([2; 16], 60)].into());
        assert!(s.page_db_death_times("b").unwrap().is_empty());
        drop(s);
        let reopened = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            reopened.page_db_death_times("a").unwrap(),
            [([2; 16], 60)].into()
        );
    }

    #[test]
    fn complete_publication_moves_generation_and_cursor_together() {
        let (_dir, s) = store();
        let seq = s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                [3; 16],
                [0xA3; 32],
                [0xB3; 16],
                2,
                ChunkPolicy::ContentDefined,
                5,
                1_000,
                &[],
                None,
            )
            .unwrap();
        assert!(!s.generation(Some(seq)).unwrap().unwrap().published);
        assert_eq!(s.journal_cursor().unwrap(), (0, [0; 16]));

        s.complete_publication(seq, 700, 4, 12, [0xC3; 16]).unwrap();

        let generation = s.generation(Some(seq)).unwrap().unwrap();
        assert!(generation.published);
        assert_eq!(generation.uploaded_bytes, Some(700));
        assert_eq!(generation.uploaded_objects, Some(4));
        assert_eq!(s.journal_cursor().unwrap(), (12, [0xC3; 16]));
    }

    #[test]
    fn retirement_tombstone_and_generation_delete_commit_or_roll_back_together() {
        let (_dir, s) = store();
        let pub_id = [0x61; 16];
        let commit_hash = [0x62; 32];
        let device_seq = s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                pub_id,
                commit_hash,
                [0x63; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER poison_generation_delete
                     BEFORE DELETE ON generations
                     BEGIN
                       SELECT RAISE(ABORT, 'simulated crash after tombstone insert');
                     END;",
                )?;
                Ok(())
            })
            .unwrap();

        assert!(s.delete_generation(device_seq, "atomicity_test").is_err());
        assert!(s.generation(Some(device_seq)).unwrap().is_some());
        assert_eq!(
            s.generation_retirement_tombstone(commit_hash).unwrap(),
            None,
            "the tombstone insert must roll back when the subsequent DELETE aborts"
        );

        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch("DROP TRIGGER poison_generation_delete;")?;
                Ok(())
            })
            .unwrap();
        s.delete_generation(device_seq, "atomicity_test").unwrap();
        assert!(s.generation(Some(device_seq)).unwrap().is_none());
        let tombstone = s
            .generation_retirement_tombstone(commit_hash)
            .unwrap()
            .unwrap();
        assert_eq!(tombstone.device_seq, device_seq);
        assert_eq!(tombstone.pub_id, pub_id);
        assert_eq!(tombstone.cause, "atomicity_test");
    }

    #[test]
    fn explicit_backfill_records_attested_identity_without_changing_allocator() {
        let (_dir, s) = store();
        for sequence in 1..=147 {
            let reservation = s.reserve_generation().unwrap();
            assert_eq!(reservation.device_seq(), sequence);
        }
        let before = s
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT reserved_through FROM generation_seq_watermark WHERE id = 1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap();
        let pub_id = hex_array("9c01a49b14470b73815a80477d8a1695");
        let commit_hash =
            hex_array("fe1d68af80270490f4492cd54ae5610f93796f699d6fc3c0ecc92d87beabe102");
        s.backfill_generation_retirement(
            144,
            pub_id,
            commit_hash,
            "operator_backfill: ledger gap, retirement log, live head_probe",
        )
        .unwrap();
        let after = s
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT reserved_through FROM generation_seq_watermark WHERE id = 1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap();

        assert_eq!(before, 147);
        assert_eq!(
            after, before,
            "backfill must not allocate or rewind a sequence"
        );
        let tombstone = s
            .generation_retirement_tombstone(commit_hash)
            .unwrap()
            .unwrap();
        assert_eq!(tombstone.device_seq, 144);
        assert_eq!(tombstone.pub_id, pub_id);
        assert_eq!(tombstone.commit_hash, commit_hash);
    }

    #[test]
    fn complete_publication_rolls_back_when_cursor_write_fails() {
        let (_dir, s) = store();
        let seq = s
            .record_generation_full(
                s.reserve_generation().unwrap(),
                [4; 16],
                [0xA4; 32],
                [0xB4; 16],
                2,
                ChunkPolicy::ContentDefined,
                5,
                1_000,
                &[],
                None,
            )
            .unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER poison_journal_cursor
                     BEFORE INSERT ON journal_chain
                     BEGIN
                       SELECT RAISE(ABORT, 'poisoned journal cursor write');
                     END;",
                )?;
                Ok(())
            })
            .unwrap();

        assert!(s
            .complete_publication_with_page_db_deaths(
                seq,
                700,
                4,
                12,
                [0xC4; 16],
                Some(&PageDbHeadDeaths {
                    entries: ["db".into()].into(),
                    captured: vec![PageDbSlabDeaths {
                        entry_id: "db".into(),
                        capture_time_ms: 100,
                        dead_slabs: [[1; 16]].into()
                    }],
                })
            )
            .is_err());
        assert!(s.page_db_death_times("db").unwrap().is_empty());

        let generation = s.generation(Some(seq)).unwrap().unwrap();
        assert!(!generation.published);
        assert_eq!(generation.uploaded_bytes, None);
        assert_eq!(generation.uploaded_objects, None);
        assert_eq!(s.journal_cursor().unwrap(), (0, [0; 16]));
    }

    #[test]
    fn legacy_generation_row_defaults_to_content_defined_policy() {
        let (_dir, s) = store();
        // Omit the chunk-policy column to simulate a row written before it
        // was added; the schema default must preserve the historical CDC policy.
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO generations
                     (pub_id, commit_hash, manifest_object_id, key_epoch, entry_count,
                      staged_bytes, published, created_at)
                     VALUES (?1, ?2, ?3, 0, 1, 0, 0, unixepoch())",
                    params![[0xF1u8; 16], [0xF2u8; 32], [0xF3u8; 16]],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            s.generation(None).unwrap().unwrap().chunk_policy,
            ChunkPolicy::ContentDefined
        );
    }

    #[test]
    fn migration_15_keeps_legacy_generation_accounting_unknown() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO generations
                     (pub_id, commit_hash, manifest_object_id, key_epoch, entry_count,
                      staged_bytes, published, created_at)
                     VALUES (?1, ?2, ?3, 0, 2, 123, 1, 7)",
                    params![[0xA1u8; 16], [0xA2u8; 32], [0xA3u8; 16]],
                )?;
                Ok(())
            })
            .unwrap();
        let row = s.generation(None).unwrap().unwrap();
        assert_eq!(row.entry_count, 2);
        assert_eq!(row.staged_bytes, 123);
        assert_eq!(row.uploaded_bytes, None);
        assert_eq!(row.created_at, 7);
    }

    #[test]
    fn pending_restore_unit_selection_breaks_timestamp_ties_by_run_id() {
        let (_dir, store) = store();
        for id in [1, 2] {
            store
                .create_restore_unit_run(&RestoreUnitRow {
                    run_id: [id; 16],
                    kind: "session".into(),
                    unit_id: "s-1".into(),
                    generation: 7,
                    command_id: [id; 16],
                    participant_plan_digest: Some([3; 32]),
                    state: "persisted".into(),
                    owner_outcomes_json: b"[]".to_vec(),
                    created_at: 11,
                })
                .unwrap();
        }
        assert_eq!(
            store
                .pending_restore_unit_run_for_plan("session", "s-1", 7, None)
                .unwrap()
                .unwrap()
                .run_id,
            [2; 16]
        );
    }

    #[test]
    fn restore_unit_run_persists_command_and_owner_outcomes() {
        let (_dir, s) = store();
        let row = RestoreUnitRow {
            run_id: [1; 16],
            kind: "session".into(),
            unit_id: "s-1".into(),
            generation: 7,
            command_id: [2; 16],
            participant_plan_digest: Some([3; 32]),
            state: "persisted".into(),
            owner_outcomes_json: b"[]".to_vec(),
            created_at: 11,
        };
        s.create_restore_unit_run(&row).unwrap();
        let loaded = s.restore_unit_run([1; 16]).unwrap().unwrap();
        assert_eq!(loaded.command_id, [2; 16]);
        assert_eq!(loaded.participant_plan_digest, Some([3; 32]));
        s.update_restore_unit_run([1; 16], "completed", br#"[{"module":"broca"}]"#)
            .unwrap();
        let loaded = s.restore_unit_run([1; 16]).unwrap().unwrap();
        assert_eq!(loaded.state, "completed");
        assert_eq!(loaded.owner_outcomes_json, br#"[{"module":"broca"}]"#);
    }

    #[test]
    fn migration_21_marks_legacy_restore_unit_plan_unknown() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "DROP TABLE restore_unit_runs;
                     CREATE TABLE restore_unit_runs (
                         run_id BLOB PRIMARY KEY,
                         kind TEXT NOT NULL,
                         unit_id TEXT NOT NULL,
                         generation INTEGER NOT NULL,
                         command_id BLOB NOT NULL,
                         state TEXT NOT NULL CHECK (state IN (
                             'persisted','materializing','invoking','completed'
                         )),
                         owner_outcomes_json BLOB NOT NULL,
                         created_at INTEGER NOT NULL
                     ) STRICT;
                     INSERT INTO restore_unit_runs
                         (run_id, kind, unit_id, generation, command_id, state,
                          owner_outcomes_json, created_at)
                     VALUES (
                         X'01010101010101010101010101010101',
                         'session', 's-1', 7,
                         X'02020202020202020202020202020202',
                         'invoking',
                         X'5B7B226D6F64756C65223A2262726F6361227D5D',
                         11
                     );",
                )?;
                let migration = MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 21)
                    .expect("restore participant plan migration");
                conn.execute_batch(migration.statements)?;
                Ok(())
            })
            .unwrap();

        let loaded = s.restore_unit_run([1; 16]).unwrap().unwrap();
        assert_eq!(loaded.participant_plan_digest, None);
        assert_eq!(loaded.state, "invoking");
        assert_eq!(loaded.owner_outcomes_json, br#"[{"module":"broca"}]"#);
    }

    #[test]
    fn restore_journal_states_and_recovery_candidates() {
        let (_dir, s) = store();
        let rid = [7; 16];
        for (entry, state) in [("a", "committed"), ("b", "installed"), ("c", "prepared")] {
            s.put_restore_state(&RestoreRow {
                restore_id: rid,
                entry_id: entry.into(),
                state: state.into(),
                detail_blob: None,
            })
            .unwrap();
        }
        let terminal_rid = [8; 16];
        for (entry, state) in [("a", "prepared"), ("b", "rolled_back")] {
            s.put_restore_state(&RestoreRow {
                restore_id: terminal_rid,
                entry_id: entry.into(),
                state: state.into(),
                detail_blob: None,
            })
            .unwrap();
        }
        let rows = s.restore_rows(rid).unwrap();
        assert_eq!(rows.len(), 3);
        // Crash recovery: INSTALLED-not-COMMITTED must be identifiable.
        let needs_rollback: Vec<_> = rows
            .iter()
            .filter(|r| r.state == "installed")
            .map(|r| r.entry_id.as_str())
            .collect();
        assert_eq!(needs_rollback, vec!["b"]);
        assert_eq!(s.restore_recovery_candidates().unwrap(), vec![rid]);
        // Unknown state is unrepresentable (CHECK constraint).
        let bad = s.put_restore_state(&RestoreRow {
            restore_id: rid,
            entry_id: "x".into(),
            state: "exploded".into(),
            detail_blob: None,
        });
        assert!(bad.is_err());
    }

    #[test]
    fn restore_run_metadata_and_first_progress_are_atomic() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER refuse_progress BEFORE INSERT ON restore_journal
             BEGIN SELECT RAISE(ABORT,'injected progress failure'); END;",
                )
            })
            .unwrap();
        assert!(s
            .record_restore_progress([4; 16], "a", "prepared", || Ok(b"paths".to_vec()))
            .is_err());
        let (rows, detail) = s.restore_rows_shared([4; 16]).unwrap();
        assert!(rows.is_empty());
        assert!(
            detail.is_none(),
            "failed progress must not leave an orphan plan"
        );
        s.inner
            .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER refuse_progress"))
            .unwrap();

        s.record_restore_progress([4; 16], "a", "prepared", || Ok(b"paths".to_vec()))
            .unwrap();
        s.record_restore_progress([4; 16], "b", "prepared", || {
            panic!("metadata must not be re-encoded")
        })
        .unwrap();
        s.finalize_restore_plan([4; 16], b"consented plan").unwrap();
        assert!(s.finalize_restore_plan([4; 16], b"replacement").is_err());
        s.record_restore_progress([4; 16], "a", "installing", || {
            panic!("progress must not rewrite the plan")
        })
        .unwrap();
        let (rows, detail) = s.restore_rows_shared([4; 16]).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.detail_blob.is_none()));
        assert_eq!(detail.as_deref(), Some(b"consented plan".as_slice()));
        assert_eq!(s.restore_recovery_candidates().unwrap(), vec![[4; 16]]);
        s.delete_restore_run([4; 16]).unwrap();
        assert_eq!(s.restore_rows_shared([4; 16]).unwrap(), (Vec::new(), None));
    }

    #[test]
    fn restore_preparation_evidence_and_progress_update_atomically() {
        let (_dir, s) = store();
        let id = [0x43; 16];
        s.record_restore_preparation(id, "a", "prepared", b"first expectation", || {
            Ok(b"shared paths".to_vec())
        })
        .unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER refuse_preparation BEFORE INSERT ON restore_journal
             BEGIN SELECT RAISE(ABORT,'injected preparation failure'); END;",
                )
            })
            .unwrap();
        assert!(s
            .record_restore_preparation(
                id,
                "b",
                "prepared",
                b"second expectation",
                || unreachable!()
            )
            .is_err());
        let (rows, detail) = s.restore_rows_shared(id).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry_id, "a");
        assert_eq!(
            rows[0].detail_blob.as_deref(),
            Some(b"first expectation".as_slice())
        );
        assert_eq!(detail.as_deref(), Some(b"shared paths".as_slice()));
        s.inner
            .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER refuse_preparation"))
            .unwrap();
        s.record_restore_preparation(
            id,
            "b",
            "prepared",
            b"second expectation",
            || unreachable!(),
        )
        .unwrap();
        s.finalize_restore_plan(id, b"consented plan").unwrap();
        s.record_restore_preparation(
            id,
            "a",
            "installing",
            b"first expectation and absence proof",
            || unreachable!(),
        )
        .unwrap();
        s.record_restore_progress(id, "a", "installed", || unreachable!())
            .unwrap();
        let (rows, detail) = s.restore_rows_shared(id).unwrap();
        let first = rows.iter().find(|row| row.entry_id == "a").unwrap();
        assert_eq!(first.state, "installed");
        assert_eq!(
            first.detail_blob.as_deref(),
            Some(b"first expectation and absence proof".as_slice())
        );
        assert_eq!(
            rows.iter()
                .find(|row| row.entry_id == "b")
                .unwrap()
                .detail_blob
                .as_deref(),
            Some(b"second expectation".as_slice())
        );
        assert_eq!(detail.as_deref(), Some(b"consented plan".as_slice()));
    }

    #[test]
    fn restore_plan_cannot_change_after_installing() {
        let (_dir, s) = store();
        s.record_restore_progress([5; 16], "a", "prepared", || Ok(b"paths".to_vec()))
            .unwrap();
        s.record_restore_progress([5; 16], "a", "installing", || unreachable!())
            .unwrap();
        assert!(s.finalize_restore_plan([5; 16], b"late plan").is_err());
        assert_eq!(
            s.restore_rows_shared([5; 16]).unwrap().1.as_deref(),
            Some(b"paths".as_slice())
        );
    }

    #[test]
    fn migration_59_preserves_legacy_restore_rows() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        let row = RestoreRow {
            restore_id: [6; 16],
            entry_id: "a".into(),
            state: "installed".into(),
            detail_blob: Some(b"legacy plan".to_vec()),
        };
        {
            let older = EngramStore::open_with_chain(&descriptor, migrations_before(59)).unwrap();
            older.put_restore_state(&row).unwrap();
        }
        let upgraded = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            upgraded.restore_rows_shared(row.restore_id).unwrap(),
            (vec![row.clone()], None)
        );
        upgraded
            .record_restore_progress(row.restore_id, &row.entry_id, "rolled_back", || {
                Ok(b"legacy plan".to_vec())
            })
            .unwrap();
        let (rows, detail) = upgraded.restore_rows_shared(row.restore_id).unwrap();
        assert!(
            detail.is_none(),
            "legacy recovery retains its per-row authority"
        );
        assert_eq!(rows[0].state, "rolled_back");
        assert_eq!(rows[0].detail_blob, row.detail_blob);
    }

    #[test]
    fn shared_restore_metadata_follows_journal_account_lifecycle() {
        let (_dir, s) = store();
        s.record_restore_progress([7; 16], "a", "prepared", || Ok(b"paths".to_vec()))
            .unwrap();
        s.inner
            .with_conn_fenced(|conn| wipe_backup_plane_rows(conn))
            .unwrap();
        assert_eq!(
            s.restore_rows_shared([7; 16]).unwrap().1.as_deref(),
            Some(b"paths".as_slice())
        );
        s.clear_for_unenroll().unwrap();
        assert_eq!(s.restore_rows_shared([7; 16]).unwrap(), (Vec::new(), None));
    }

    #[test]
    fn migration_60_backup_wipe_journal_survives_each_completion_boundary() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let older = EngramStore::open_with_chain(&descriptor, migrations_before(60)).unwrap();
            older
                .record_restore_progress([7; 16], "a", "prepared", || Ok(b"kept".to_vec()))
                .unwrap();
        }
        let mut s = EngramStore::open(&descriptor).unwrap();
        assert!(s.backup_wipe_journal().unwrap().is_none());
        s.prepare_backup_wipe([6; 16], b"exact signed act", false)
            .unwrap();
        for phase in ["prepared", "cloud_complete", "local_cleared"] {
            drop(s);
            s = EngramStore::open(&descriptor).unwrap();
            let journal = s.backup_wipe_journal().unwrap().unwrap();
            assert_eq!(journal.phase, phase);
            assert_eq!(journal.record_wire, b"exact signed act");
            assert!(
                s.prepare_backup_wipe([6; 16], b"new act", true).is_err(),
                "fresh must not replace {phase}"
            );
            s.advance_backup_wipe(
                &journal,
                if phase == "local_cleared" {
                    Some("{\"wiped\":true}")
                } else {
                    None
                },
            )
            .unwrap();
        }
        drop(s);
        let s = EngramStore::open(&descriptor).unwrap();
        let complete = s.backup_wipe_journal().unwrap().unwrap();
        assert_eq!(complete.phase, "complete");
        assert_eq!(complete.result_json.as_deref(), Some("{\"wiped\":true}"));
        assert_eq!(
            s.restore_rows_shared([7; 16]).unwrap().1.as_deref(),
            Some(b"kept".as_slice())
        );
        assert!(s.prepare_backup_wipe([6; 16], b"new act", false).is_err());
        s.prepare_backup_wipe([6; 16], b"new act", true).unwrap();
        assert_eq!(
            s.backup_wipe_journal().unwrap().unwrap().record_wire,
            b"new act"
        );
    }

    #[test]
    fn backup_wipe_journal_is_cleared_with_the_account() {
        for cleanup in ["unenroll", "mark_purged", "purge"] {
            let (_dir, s) = store();
            s.prepare_backup_wipe([6; 16], b"act", false).unwrap();
            match cleanup {
                "unenroll" => s.clear_for_unenroll().unwrap(),
                "mark_purged" => s.mark_cloud_purged().unwrap(),
                _ => {
                    s.put_pending_purge(PendingPurge {
                        account_id: [6; 16],
                    })
                    .unwrap();
                    s.complete_pending_purge([6; 16]).unwrap();
                }
            }
            assert!(s.backup_wipe_journal().unwrap().is_none(), "{cleanup}");
        }
    }

    #[test]
    fn restore_run_summaries_group_states_and_delete_removes_one_run() {
        let (_dir, s) = store();
        for (rid, entry, state) in [
            ([2; 16], "a", "committed"),
            ([2; 16], "b", "committed"),
            ([1; 16], "a", "prepared"),
            ([1; 16], "b", "rolled_back"),
        ] {
            s.put_restore_state(&RestoreRow {
                restore_id: rid,
                entry_id: entry.into(),
                state: state.into(),
                detail_blob: None,
            })
            .unwrap();
        }
        let summaries = s.restore_run_summaries().unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].restore_id, [1; 16]);
        assert_eq!(
            summaries[0].states,
            ["prepared".to_string(), "rolled_back".to_string()].into()
        );
        assert_eq!(summaries[1].states, ["committed".to_string()].into());
        assert!(summaries[1].last_updated_at > 0);

        s.delete_restore_run([1; 16]).unwrap();
        assert!(s.restore_rows([1; 16]).unwrap().is_empty());
        assert_eq!(s.restore_rows([2; 16]).unwrap().len(), 2);
    }

    #[test]
    fn pending_purge_is_the_durable_witness_until_local_completion() {
        let (_dir, store) = store();
        let pending = PendingPurge {
            account_id: [0xA1; 16],
        };
        store.put_pending_purge(pending).unwrap();
        store.put_pending_purge(pending).unwrap();
        assert_eq!(store.pending_purge().unwrap(), Some(pending));
        assert!(!store.cloud_purged().unwrap());
        assert!(store
            .put_pending_purge(PendingPurge {
                account_id: [0xB2; 16],
            })
            .is_err());

        store.complete_pending_purge(pending.account_id).unwrap();
        assert!(store.pending_purge().unwrap().is_none());
        assert!(store.cloud_purged().unwrap());
    }

    #[test]
    fn rotation_wal_preserves_derivation_and_confirmation_seed_until_cleanup() {
        let (_dir, s) = store();
        let row = RotationWalRow {
            derivation_seed: [0x51; 32],
            new_epoch: 7,
            control_record: vec![1, 2, 3, 4],
            state: RotationWalState::Prepared,
        };
        s.put_rotation_wal(&row).unwrap();
        s.put_rotation_wal(&row).unwrap();
        assert_eq!(s.rotation_wal().unwrap(), Some(row.clone()));
        assert!(s
            .advance_rotation_wal(row.derivation_seed, RotationWalState::Applied)
            .is_err());
        s.advance_rotation_wal(row.derivation_seed, RotationWalState::RecordCommitted)
            .unwrap();
        s.put_pending_recovery_confirm(&PendingRecoveryConfirm {
            account_id: [0xA1; 16],
            code_hash: [0xC1; 32],
            key_epoch: row.new_epoch,
            derivation_seed: Some(row.derivation_seed),
            reset_record: None,
            rekey_record: None,
        })
        .unwrap();
        assert_eq!(
            s.pending_recovery_confirm()
                .unwrap()
                .unwrap()
                .derivation_seed,
            Some(row.derivation_seed)
        );
        s.advance_rotation_wal(row.derivation_seed, RotationWalState::Applied)
            .unwrap();
        s.clear_rotation_wal(row.derivation_seed).unwrap();
        assert!(s.rotation_wal().unwrap().is_none());
        assert!(s.pending_recovery_confirm().unwrap().is_some());
    }

    #[test]
    fn lease_state_roundtrip_all_states() {
        let (_dir, s) = store();
        let all = [
            LeaseState::Inactive,
            LeaseState::Active,
            LeaseState::Uncertain,
            LeaseState::LocalOnly,
            LeaseState::Handoff,
            LeaseState::TakeoverVerify,
            LeaseState::Ambiguous,
            LeaseState::AcquireAmbiguous,
            LeaseState::Parked,
            LeaseState::Forked,
        ];
        for (i, state) in all.into_iter().enumerate() {
            let row = LeaseRow {
                session_ref: [i as u8; 16],
                state,
                classification_term: Some(7),
                classification_token_hash: Some([8; 32]),
                classification_cloud_durable: Some(true),
                pub_ok: match i % 4 {
                    0 => LeasePubOk::Ok,
                    1 => LeasePubOk::QuotaBlocked,
                    2 => LeasePubOk::EntitlementBlocked,
                    _ => LeasePubOk::CorruptParked,
                },
                last_token_hash: Some([9; 32]),
                acquire_id: (state == LeaseState::AcquireAmbiguous).then_some([4; 16]),
                ack_through_seq: 11,
                renewal_deadline_unix_ms: (state == LeaseState::Uncertain).then_some(12_345),
            };
            s.put_lease_state(&row).unwrap();
            let loaded = s.get_lease_state([i as u8; 16]).unwrap().unwrap();
            assert_eq!(loaded, row);
            assert_eq!(s.lease_loss_cause(row.session_ref).unwrap(), None);
            for cause in [LeaseLossCause::Expired, LeaseLossCause::ForeignHolder] {
                s.put_lease_loss_cause(row.session_ref, Some(cause))
                    .unwrap();
                s.put_lease_state(&row).unwrap();
                assert_eq!(s.lease_loss_cause(row.session_ref).unwrap(), Some(cause));
            }
            s.put_lease_loss_cause(row.session_ref, None).unwrap();
            assert_eq!(s.lease_loss_cause(row.session_ref).unwrap(), None);
        }
    }

    #[test]
    fn session_roots_are_monotonic_and_fork_nonce_is_stable() {
        let (_dir, s) = store();
        let first = SessionRootRow {
            session_ref: [1; 16],
            last_verified_token_hash: [2; 32],
            token_seq: 3,
        };
        s.put_session_root(&first).unwrap();
        assert!(s
            .put_session_root(&SessionRootRow {
                token_seq: 2,
                ..first.clone()
            })
            .is_err());
        assert_eq!(s.session_root([1; 16]).unwrap(), Some(first));
        let nonce = s.fork_nonce([1; 16], [9; 32]).unwrap();
        assert_eq!(nonce, s.fork_nonce([1; 16], [9; 32]).unwrap());
        assert_ne!(nonce, s.fork_nonce([1; 16], [8; 32]).unwrap());
        s.put_durable_watermark([1; 16], 12).unwrap();
        s.put_durable_watermark([1; 16], 4).unwrap();
        assert_eq!(s.durable_watermark([1; 16]).unwrap(), Some(12));
    }

    #[test]
    fn session_stream_offsets_survive_restart_and_wal_pruning() {
        let (dir, s) = store();
        let session = [0xA8; 16];
        assert_eq!(
            s.append_session_record(session, "host", Some(0), 3, esr("host", b"one"))
                .unwrap(),
            SessionRecordAppend::Appended {
                seq: 1,
                offset: 0,
                end_offset: 3
            }
        );
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(
            s.session_stream_offsets(session).unwrap()["host"],
            3,
            "the local append survives without an upload"
        );
        s.append_session_record(session, "mc", Some(0), 4, esr("mc", b"snap"))
            .unwrap();
        s.append_session_record(session, "host", Some(3), 3, esr("host", b"two"))
            .unwrap();
        s.put_writer_uploaded_through(session, 3).unwrap();
        let mut plan = sample_fold_plan();
        plan.last_seq = 3;
        s.put_writer_fold_plan(session, &plan, &[]).unwrap();
        s.complete_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        let before = session_wal_rows(&s, session);
        assert_eq!(before.len(), 1);
        assert_eq!(
            s.append_session_record(session, "host", Some(0), 5, |_| panic!(
                "mismatch must not invoke the encoder"
            ))
            .unwrap(),
            SessionRecordAppend::OffsetMismatch { expected_offset: 6 }
        );
        assert_eq!(session_wal_rows(&s, session), before);
        assert_eq!(
            s.session_stream_offsets(session).unwrap(),
            std::collections::BTreeMap::from([("host".into(), 6), ("mc".into(), 4)])
        );
        assert_eq!(
            s.append_session_record(session, "host", Some(6), 1, esr("host", b"x"))
                .unwrap(),
            SessionRecordAppend::Appended {
                seq: 4,
                offset: 6,
                end_offset: 7
            }
        );
    }

    #[test]
    fn session_record_and_stream_offset_commit_atomically() {
        let (_dir, s) = store();
        let session = [0xA9; 16];
        s.inner.with_conn_fenced(|conn| conn.execute_batch("CREATE TRIGGER refuse_stream_offset BEFORE INSERT ON session_stream_offsets BEGIN SELECT RAISE(ABORT, 'injected stream offset failure'); END")).unwrap();
        assert!(s
            .append_session_record(session, "host", Some(0), 3, esr("host", b"one"))
            .is_err());
        assert!(s.session_stream_offsets(session).unwrap().is_empty());
        assert!(
            session_wal_rows(&s, session).is_empty(),
            "failure writing the offset must roll back the record too"
        );
    }

    /// Frame a payload the way the module's session record encoder does.
    fn esr(stream: &str, payload: &[u8]) -> impl Fn(u64) -> Result<Vec<u8>, String> {
        let (stream, payload) = (stream.to_owned(), payload.to_vec());
        move |offset| {
            engram_core::session_index::encode_record_frame(&stream, offset, &payload)
                .map_err(|error| error.to_string())
        }
    }

    fn index_rows(s: &EngramStore, session_ref: [u8; 16]) -> Vec<(u64, String, u64, u64)> {
        s.inner
            .with_conn(|conn| {
                conn.prepare(
                    "SELECT seq,stream,start_offset,end_offset FROM session_record_index
                     WHERE session_ref=?1 ORDER BY seq",
                )?
                .query_map(params![session_ref], |row| {
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get(1)?,
                        row.get::<_, i64>(2)? as u64,
                        row.get::<_, i64>(3)? as u64,
                    ))
                })?
                .collect()
            })
            .unwrap()
    }

    /// The digest the index must reproduce, hashed in one pass over the
    /// original bytes. engram-core's own tests check this one-pass hash
    /// against the `sha2` crate, so here it serves as the reference.
    fn one_pass_sha256(bytes: &[u8]) -> [u8; 32] {
        let mut running = engram_core::session_index::RunningSha256::new();
        running.update(bytes);
        running.finish()
    }

    fn prune_all_uploaded(s: &EngramStore, session: [u8; 16], through: u64) {
        s.put_writer_uploaded_through(session, through).unwrap();
        let mut plan = sample_fold_plan();
        plan.covered_through = through;
        plan.last_seq = through;
        plan.retention_floor = through + 1;
        s.put_writer_fold_plan(session, &plan, &[]).unwrap();
        s.complete_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        assert!(session_wal_rows(s, session).is_empty(), "payloads pruned");
    }

    #[test]
    fn covered_stream_end_survives_pruning_and_is_isolated() {
        let (_dir, s) = store();
        let session = [0xC8; 16];
        s.append_session_record(session, "reserved:a", Some(0), 3, esr("reserved:a", b"abc"))
            .unwrap();
        s.append_session_record(
            session,
            "reserved:b",
            Some(0),
            6,
            esr("reserved:b", b"abcdef"),
        )
        .unwrap();
        s.append_session_record(session, "reserved:a", Some(3), 2, esr("reserved:a", b"de"))
            .unwrap();
        prune_all_uploaded(&s, session, 3);
        assert_eq!(
            s.session_stream_covered_offset(session, "reserved:a", 2)
                .unwrap(),
            Some(3)
        );
        assert_eq!(
            s.session_stream_covered_offset(session, "reserved:a", 3)
                .unwrap(),
            Some(5)
        );
        assert_eq!(
            s.session_stream_covered_offset(session, "reserved:b", 1)
                .unwrap(),
            None
        );
        assert_eq!(
            s.session_stream_covered_offset(session, "absent", 3)
                .unwrap(),
            None
        );
        assert_eq!(
            s.session_stream_covered_offset([0xC9; 16], "reserved:a", 3)
                .unwrap(),
            None
        );
    }

    #[test]
    fn stream_digests_from_the_index_match_the_original_bytes_after_pruning() {
        let (dir, s) = store();
        let session = [0xB1; 16];
        const LONG: &str = "reserved:ooooooooooooooooooooooooooooooooooooooooooooooooooooooo";
        assert_eq!(LONG.len(), 64);
        let big: Vec<u8> = (0..150u32).map(|i| (i % 251) as u8).collect();
        // Two streams interleave. Record boundaries fall mid-line and
        // mid-block, and one record is empty.
        let records: [(&str, &[u8]); 6] = [
            ("reserved:mc", b"{\"a\":1}\n{\"b\""),
            (LONG, &[b'x'; 64]),
            ("reserved:mc", b":2}\n"),
            ("reserved:mc", b""),
            (LONG, b"y"),
            ("reserved:mc", &big),
        ];
        let mut ends = Vec::new();
        let mut a_bytes = Vec::new();
        let mut b_bytes = Vec::new();
        for (stream, payload) in records {
            let bytes = if stream == LONG {
                &mut b_bytes
            } else {
                &mut a_bytes
            };
            let offset = bytes.len() as u64;
            let appended = s
                .append_session_record(
                    session,
                    stream,
                    Some(offset),
                    payload.len() as u64,
                    esr(stream, payload),
                )
                .unwrap();
            let SessionRecordAppend::Appended { seq, .. } = appended else {
                panic!("offset mismatch");
            };
            bytes.extend_from_slice(payload);
            ends.push((stream, seq, bytes.len() as u64, one_pass_sha256(bytes)));
        }
        assert_eq!(
            index_rows(&s, session)
                .iter()
                .map(|row| row.0)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6],
            "every admitted record has an index row"
        );
        prune_all_uploaded(&s, session, 6);
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        for (stream, seq, end, digest) in &ends {
            let found = s
                .session_stream_digest(session, stream, *end)
                .unwrap()
                .unwrap();
            assert_eq!(
                found.digest, *digest,
                "the index digest of {stream} at {end} must match the original bytes"
            );
            // The empty record ends where its predecessor did; the first
            // record reaching that end is reported.
            if *seq != 4 {
                assert_eq!(found.seq, *seq);
            } else {
                assert_eq!(found.seq, 3);
            }
        }
        // Digests computed outside this crate (Python hashlib) over the
        // concatenated payloads.
        assert_eq!(a_bytes.len(), 166);
        assert_eq!(
            s.session_stream_digest(session, "reserved:mc", 166)
                .unwrap()
                .unwrap()
                .digest,
            hex_array::<32>("b46e5f1ef569b71c33dae399bbfb2c5dc1db4f938843d0e26a99483ccf94a803")
        );
        assert_eq!(
            s.session_stream_digest(session, LONG, 65)
                .unwrap()
                .unwrap()
                .digest,
            hex_array::<32>("96a61e9b7c14acffb7416037498d0eb7087fa0d54a481b661e65529a98e1eb54")
        );
        // An offset no record ends at has no stored state.
        assert_eq!(
            s.session_stream_digest(session, "reserved:mc", 5).unwrap(),
            None
        );
        assert_eq!(
            s.session_stream_digest(session, "reserved:none", 0)
                .unwrap(),
            None
        );
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn verification_import_appends_index_rows_and_admission_continues_the_chain() {
        let (_dir, s) = store();
        let session = [0xB2; 16];
        // Verification imports decoded cloud records one framed WAL record at
        // a time and then merges the stream ends.
        let mut ends = std::collections::BTreeMap::new();
        for (offset, payload) in [(0u64, b"abc".as_slice()), (3, b"defg".as_slice())] {
            let frame =
                engram_core::session_index::encode_record_frame("reserved:mc", offset, payload)
                    .unwrap();
            s.append_session_wal(session, &frame).unwrap();
            ends.insert("reserved:mc".to_string(), offset + payload.len() as u64);
        }
        s.import_session_stream_offsets(session, &ends).unwrap();
        assert_eq!(
            index_rows(&s, session),
            vec![
                (1, "reserved:mc".into(), 0, 3),
                (2, "reserved:mc".into(), 3, 7)
            ],
            "verification import must write each record's index row"
        );
        assert_eq!(
            s.session_stream_digest(session, "reserved:mc", 7)
                .unwrap()
                .unwrap(),
            SessionStreamDigest {
                seq: 2,
                digest: one_pass_sha256(b"abcdefg")
            },
            "the digest finished from imported running state must match the bytes"
        );
        // The next local admission continues the imported running state.
        s.append_session_record(
            session,
            "reserved:mc",
            Some(7),
            70,
            esr("reserved:mc", &[b'h'; 70]),
        )
        .unwrap();
        prune_all_uploaded(&s, session, 3);
        assert_eq!(
            s.session_stream_digest(session, "reserved:mc", 77)
                .unwrap()
                .expect("admission must continue the imported running state")
                .digest,
            hex_array::<32>("7307ee3a44539d5d87e27bbf904e028ebe727ae9f91e138e332cfb4e4fce7bb1"),
            "admission must continue the imported running state"
        );
    }

    #[test]
    fn index_row_commits_atomically_with_the_wal_append() {
        let (_dir, s) = store();
        let session = [0xB3; 16];
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER refuse_index BEFORE INSERT ON session_record_index
                     BEGIN SELECT RAISE(ABORT, 'injected index failure'); END",
                )
            })
            .unwrap();
        assert!(
            s.append_session_record(session, "host", Some(0), 3, esr("host", b"one"))
                .is_err(),
            "admission must fail when its index row fails"
        );
        let frame = engram_core::session_index::encode_record_frame("host", 0, b"one").unwrap();
        assert!(
            s.append_session_wal(session, &frame).is_err(),
            "a framed WAL append must fail when its index row fails"
        );
        assert!(session_wal_rows(&s, session).is_empty());
        assert!(s.session_stream_offsets(session).unwrap().is_empty());
        assert_eq!(s.session_wal_watermark(session).unwrap(), 0);
    }

    #[test]
    fn admission_refuses_a_frame_that_disagrees_with_its_cursor() {
        let (_dir, s) = store();
        let session = [0xB4; 16];
        type Framer = Box<dyn Fn(u64) -> Result<Vec<u8>, String>>;
        let framers: Vec<(u64, Framer)> = vec![
            // Another stream's label.
            (3, Box::new(esr("mc", b"one"))),
            // A payload length other than the admitted one.
            (4, Box::new(esr("host", b"one"))),
            // Raw payload bytes instead of an encoded record frame.
            (3, Box::new(|_| Ok(b"one".to_vec()))),
            // A frame naming offset 9, not the offset 0 the cursor assigned.
            (3, Box::new(|_| esr("host", b"one")(9))),
        ];
        for (len, framer) in framers {
            assert!(
                s.append_session_record(session, "host", Some(0), len, framer)
                    .is_err(),
                "a frame that disagrees with its admission must be refused"
            );
        }
        assert!(session_wal_rows(&s, session).is_empty());
        assert!(index_rows(&s, session).is_empty());
        assert!(s.session_stream_offsets(session).unwrap().is_empty());
        // A record-magic WAL append must be exactly one well-formed frame.
        let mut two = engram_core::session_index::encode_record_frame("host", 0, b"a").unwrap();
        two.extend(engram_core::session_index::encode_record_frame("host", 1, b"b").unwrap());
        assert!(s.append_session_wal(session, &two).is_err());
        assert!(s.append_session_wal(session, b"ESR1\x00").is_err());
        assert!(session_wal_rows(&s, session).is_empty());
        // Bytes without the record magic are not stream records.
        assert_eq!(s.append_session_wal(session, b"opaque").unwrap(), 1);
        assert!(index_rows(&s, session).is_empty());
    }

    #[test]
    fn streams_not_indexed_from_offset_zero_report_no_digest() {
        let (_dir, s) = store();
        let session = [0xB5; 16];
        // A stream that already holds 5 bytes with no index rows, as after
        // upgrading a store whose records were appended before the index.
        s.import_session_stream_offsets(
            session,
            &std::collections::BTreeMap::from([("old".to_string(), 5)]),
        )
        .unwrap();
        s.append_session_record(session, "old", Some(5), 2, esr("old", b"xy"))
            .expect("a stream whose bytes predate the index must still admit");
        assert_eq!(s.session_stream_digest(session, "old", 7).unwrap(), None);
        // A record that skips past the stream's last indexed end gets no row,
        // and neither does any later record of that stream.
        s.append_session_record(session, "new", Some(0), 3, esr("new", b"abc"))
            .unwrap();
        let gap = engram_core::session_index::encode_record_frame("new", 10, b"de").unwrap();
        s.append_session_wal(session, &gap)
            .expect("a gap in an indexed stream must not fail the append");
        let after = engram_core::session_index::encode_record_frame("new", 12, b"f").unwrap();
        s.append_session_wal(session, &after).unwrap();
        assert_eq!(
            index_rows(&s, session),
            vec![(2, "new".into(), 0, 3)],
            "only the record chained from offset 0 is indexed"
        );
        assert_eq!(s.session_stream_digest(session, "new", 12).unwrap(), None);
        assert_eq!(s.session_stream_digest(session, "new", 13).unwrap(), None);
        assert_eq!(
            s.session_stream_digest(session, "new", 3)
                .unwrap()
                .unwrap()
                .digest,
            one_pass_sha256(b"abc")
        );
    }

    #[test]
    fn uploaded_session_wal_retains_records_without_rewinding_sequence() {
        let (_dir, s) = store();
        let session_ref = [0x31; 16];
        assert_eq!(s.append_session_wal(session_ref, b"one").unwrap(), 1);
        assert_eq!(s.append_session_wal(session_ref, b"two").unwrap(), 2);
        assert_eq!(s.append_session_wal(session_ref, b"three").unwrap(), 3);

        s.put_writer_uploaded_through(session_ref, 3).unwrap();

        assert_eq!(
            session_wal_rows(&s, session_ref),
            vec![
                (1, b"one".to_vec()),
                (2, b"two".to_vec()),
                (3, b"three".to_vec())
            ]
        );
        assert_eq!(s.append_session_wal(session_ref, b"four").unwrap(), 4);
    }

    #[test]
    fn session_wal_allocator_uses_watermark_when_payload_table_is_empty() {
        let (_dir, s) = store();
        let session_ref = [0x32; 16];
        for payload in [b"one".as_slice(), b"two", b"three"] {
            s.append_session_wal(session_ref, payload).unwrap();
        }
        s.put_writer_uploaded_through(session_ref, 3).unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "DELETE FROM session_wal_records WHERE session_ref=?1",
                    params![session_ref],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(session_wal_rows(&s, session_ref).is_empty());

        assert_eq!(s.append_session_wal(session_ref, b"four").unwrap(), 4);
    }

    #[test]
    fn session_wal_upload_preserves_gap_free_unuploaded_range() {
        let (_dir, s) = store();
        let session_ref = [0x33; 16];
        for payload in [b"one".as_slice(), b"two", b"three", b"four"] {
            s.append_session_wal(session_ref, payload).unwrap();
        }

        s.put_writer_uploaded_through(session_ref, 2).unwrap();

        assert_eq!(
            session_wal_rows(&s, session_ref),
            vec![
                (1, b"one".to_vec()),
                (2, b"two".to_vec()),
                (3, b"three".to_vec()),
                (4, b"four".to_vec()),
            ]
        );
        assert_eq!(s.read_session_wal(session_ref, 3, 4).unwrap(), b"threefour");
    }

    /// The fleet single-writer guarantee holds for engram's store: a
    /// second open of the same descriptor is refused by the lease.
    #[test]
    fn writer_fold_state_and_recovery_journal_round_trip() {
        let (_dir, s) = store();
        let session_ref = [5; 16];
        assert!(s.writer_fold_state(session_ref).unwrap().is_none());
        assert!(s
            .writer_fold_recovery_journal(session_ref)
            .unwrap()
            .is_none());

        let state = WriterFoldState {
            session_ref,
            barrier_count: 64,
            tail_bytes: 4 * 1024 * 1024,
            last_fold_unix_ms: 1234,
        };
        s.put_writer_fold_state(&state).unwrap();
        s.put_writer_fold_recovery_journal(session_ref, &[1, 2, 3])
            .unwrap();
        assert_eq!(s.writer_fold_state(session_ref).unwrap(), Some(state));
        assert_eq!(
            s.writer_fold_recovery_journal(session_ref).unwrap(),
            Some(vec![1, 2, 3])
        );
    }

    #[test]
    fn migration_46_drops_legacy_intent_and_cache_without_pruning_wal() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        {
            let older = open_sqlite(&descriptor).unwrap();
            older.migrate(NS, migrations_before(46)).unwrap();
            older.with_conn_fenced(|conn| {
                conn.execute("INSERT INTO writer_fold_state(session_ref,barrier_count,tail_bytes,last_fold_unix_ms,cumulative_archive_index,pending_claim_seq,pending_archive_index) VALUES(?1,64,4096,1234,X'010203',9,X'04FF00800506')", params![[5u8; 16]])?;
                conn.execute("INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,1,?2),(?1,2,?3)", params![[5u8; 16], b"one".as_slice(), b"two".as_slice()])?;
                Ok(())
            }).unwrap();
        }
        let s = open_before_backup_wipe(&descriptor);
        assert_eq!(s.schema_head().unwrap(), schema_before_backup_wipe());
        s.inner
            .with_conn(|conn| {
                assert!(conn
                    .prepare(
                        "SELECT pending_claim_seq,pending_archive_index FROM writer_fold_state"
                    )
                    .is_err());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            s.writer_fold_state([5; 16]).unwrap(),
            Some(WriterFoldState {
                session_ref: [5; 16],
                barrier_count: 64,
                tail_bytes: 4096,
                last_fold_unix_ms: 1234,
            })
        );
        assert_eq!(
            s.writer_fold_recovery_journal([5; 16]).unwrap(),
            Some(Vec::new()),
            "the old flat archive cache is not a publication journal"
        );
        assert!(s.pending_writer_fold_plan([5; 16]).unwrap().is_none());
        assert_eq!(
            session_wal_rows(&s, [5; 16]),
            vec![(1, b"one".to_vec()), (2, b"two".to_vec())]
        );
        assert_eq!(s.read_session_wal([5; 16], 1, 2).unwrap(), b"onetwo");
        let mut next = sample_fold_plan();
        next.covered_through = 0;
        next.last_seq = 2;
        next.retention_floor = 1;
        s.put_writer_fold_plan([5; 16], &next, &[]).unwrap();
        s.complete_writer_fold_plan([5; 16], next.token_header_hash)
            .unwrap();
        assert_eq!(
            s.writer_fold_watermarks([5; 16])
                .unwrap()
                .unwrap()
                .covered_through,
            2
        );
        assert_eq!(s.read_session_wal([5; 16], 1, 2).unwrap(), b"onetwo");
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn sample_fold_plan() -> WriterFoldPlan {
        WriterFoldPlan {
            kind: WriterFoldKind::Fold,
            plane_version: 2,
            confirmed_state: None,
            dropped_entries: Vec::new(),
            written_summaries: Vec::new(),
            bytes_verified: Default::default(),
            next_compaction_seq: None,
            covered_through: 1,
            last_seq: 4,
            retention_floor: 3,
            lease_term: 12,
            account_generation: 7,
            token_seq: 19,
            token_header_hash: [0x60; 32],
            signed_token_header: vec![1, 7, 8],
            objects: vec![WriterFoldObject {
                object_id: [0x61; 16],
                keyset_id: [0x62; 16],
                object_type: 3,
                claim_seq: 20,
                first_seq: 2,
                last_seq: 4,
                wire_len: 4096,
                wire_b3: [0x63; 32],
                raw_len: 20,
                raw_b3: [0x64; 32],
                key_epoch: 3,
                account_generation: 7,
                sealed_metadata: Some(vec![9, 8, 7]),
            }],
            memberships: vec![WriterFoldMembership {
                index_id: [0x65; 16],
                level: 1,
                child_count: 1,
                set_digest: [0x66; 32],
                rows: vec![0x67; 17],
            }],
        }
    }

    fn sample_completed_tail(session_ref: [u8; 16]) -> CompletedTailUploadRow {
        CompletedTailUploadRow {
            claim: PendingTailClaimRow {
                session_ref,
                claim_seq: 9,
                first_seq: 2,
                last_seq: 4,
                object_id: [0x70; 16],
                wire_len: 4096,
                wire_b3: [0x71; 32],
                account_generation: 7,
                key_epoch: 3,
            },
            raw_len: 27,
            raw_b3: [0x72; 32],
            wire_len: 8192,
            wire_b3: [0x73; 32],
        }
    }

    #[test]
    fn completed_tail_binding_is_independent_of_current_write_epoch() {
        let (_dir, store) = store();
        let tail = sample_completed_tail([0x42; 16]);
        store.put_pending_tail_claim(&tail.claim).unwrap();
        store.complete_tail_upload(&tail).unwrap();
        let current_write_epoch = tail.claim.key_epoch + 1;
        let restored = store
            .completed_tail_uploads(tail.claim.session_ref)
            .unwrap()
            .pop()
            .unwrap();
        assert_ne!(restored.claim.key_epoch, current_write_epoch);
        assert_eq!(restored.wire_len, tail.wire_len);
        assert_eq!(restored.wire_b3, tail.wire_b3);
        assert_eq!(restored, tail);
    }

    #[test]
    fn root_rebuild_preserves_confirmed_union_behind_pending_fold() {
        let (_dir, store) = store();
        let session = [0x46; 16];
        let mut plan = sample_fold_plan();
        plan.objects[0].object_type = 4;
        store.put_writer_fold_plan(session, &plan, &[]).unwrap();
        store
            .put_session_protected_union(session, [0x47; 16], plan.token_seq - 1, &[[0x48; 16]])
            .unwrap();
        let before = store.session_protected_union(session).unwrap();
        store
            .prepare_writer_root_rebuild(session, 0, Some(plan.token_header_hash), b"retry")
            .unwrap();
        assert_eq!(store.session_protected_union(session).unwrap(), before);
        assert!(store.pending_writer_fold_plan(session).unwrap().is_none());
        assert_eq!(
            store.writer_fold_recovery_journal(session).unwrap(),
            Some(b"retry".to_vec())
        );
    }

    #[test]
    fn root_rebuild_refuses_a_different_union_without_clearing_it() {
        let (_dir, store) = store();
        let session = [0x45; 16];
        let mut plan = sample_fold_plan();
        plan.objects[0].object_type = 4;
        store.put_writer_fold_plan(session, &plan, &[]).unwrap();
        for (id, seq) in [
            ([0x99; 16], plan.token_seq),
            (plan.objects[0].object_id, plan.token_seq + 1),
        ] {
            store
                .put_session_protected_union(session, id, seq, &[[0x98; 16]])
                .unwrap();
            let before = store.session_protected_union(session).unwrap();
            let error = store
                .prepare_writer_root_rebuild(session, 0, Some(plan.token_header_hash), b"retry")
                .expect_err("root rebuild must refuse a different union, not clear it");
            assert!(error
                .to_string()
                .contains("root_rebuild_union_binding_mismatch"));
            assert_eq!(store.session_protected_union(session).unwrap(), before);
            assert_eq!(
                store.pending_writer_fold_plan(session).unwrap(),
                Some(plan.clone())
            );
        }
        let (_dir, store) = self::store();
        store.put_writer_fold_plan(session, &plan, &[]).unwrap();
        store
            .put_session_protected_union(
                session,
                plan.objects[0].object_id,
                plan.token_seq,
                &[[0x98; 16]],
            )
            .unwrap();
        store
            .prepare_writer_root_rebuild(session, 0, Some(plan.token_header_hash), b"retry")
            .unwrap();
        assert!(store.session_protected_union(session).unwrap().is_none());
    }

    #[test]
    fn root_rebuild_invalidates_only_uncommitted_bindings_and_keeps_all_wal_and_watermarks() {
        let (_dir, store) = store();
        let session = [0x43; 16];
        let plan = sample_fold_plan();
        let tail = sample_completed_tail(session);
        store.put_pending_tail_claim(&tail.claim).unwrap();
        store.complete_tail_upload(&tail).unwrap();
        let mut confirmed = tail.clone();
        confirmed.claim.object_id = [0x74; 16];
        confirmed.claim.first_seq = 1;
        confirmed.claim.last_seq = 1;
        confirmed.claim.claim_seq = 8;
        store.put_pending_tail_claim(&confirmed.claim).unwrap();
        store.complete_tail_upload(&confirmed).unwrap();
        let fallback = vec![(1, vec![1]), (2, vec![2]), (3, vec![3]), (4, vec![4])];
        store
            .put_writer_fold_plan(session, &plan, &fallback)
            .unwrap();
        store.put_writer_claim_seq(session, 20).unwrap();
        store.put_writer_uploaded_through(session, 1).unwrap();
        assert!(store
            .prepare_writer_root_rebuild(session, 1, Some([0; 32]), b"retry")
            .is_err());
        assert_eq!(store.completed_tail_uploads(session).unwrap().len(), 2);
        assert!(store.pending_writer_fold_plan(session).unwrap().is_some());
        store
            .prepare_writer_root_rebuild(session, 1, Some(plan.token_header_hash), b"retry")
            .unwrap();
        assert!(store.pending_writer_fold_plan(session).unwrap().is_none());
        assert_eq!(
            store.completed_tail_uploads(session).unwrap(),
            vec![confirmed]
        );
        assert_eq!(store.writer_claim_seq(session).unwrap(), Some(20));
        assert_eq!(store.writer_uploaded_through(session).unwrap(), Some(1));
        assert_eq!(
            store.writer_fold_recovery_journal(session).unwrap(),
            Some(b"retry".to_vec())
        );
        for (seq, bytes) in fallback {
            assert_eq!(
                Some(
                    store
                        .inner
                        .with_conn(|conn| conn.query_row(
                            "SELECT bytes FROM session_wal_records WHERE session_ref=?1 AND seq=?2",
                            params![session, seq],
                            |row| row.get::<_, Vec<u8>>(0)
                        ))
                        .unwrap()
                ),
                Some(bytes)
            );
        }
    }

    #[test]
    fn fold_plan_and_completed_tail_bindings_survive_reopen() {
        let (dir, s) = store();
        let session = [0x68; 16];
        let plan = sample_fold_plan();
        let tail = sample_completed_tail(session);
        s.put_pending_tail_claim(&tail.claim).unwrap();
        s.complete_tail_upload(&tail).unwrap();
        assert!(s.pending_tail_claim(session).unwrap().is_none());
        s.put_writer_fold_plan(
            session,
            &plan,
            &[(3, b"three".to_vec()), (4, b"four".to_vec())],
        )
        .unwrap();
        drop(s);
        let descriptor = StorageDescriptor {
            module_id: "engram-test".to_string(),
            storage_namespace: "engram".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().to_string(),
            },
        };
        let s = EngramStore::open(&descriptor).unwrap();
        assert_eq!(s.pending_writer_fold_plan(session).unwrap(), Some(plan));
        assert_eq!(s.completed_tail_uploads(session).unwrap(), vec![tail]);
        assert_eq!(s.read_session_wal(session, 3, 4).unwrap(), b"threefour");
        assert_eq!(s.append_session_wal(session, b"five").unwrap(), 5);
    }

    #[test]
    fn f2_expired_fold_replan_is_atomic_and_preserves_wal() {
        use engram_core::cloud::v3::session::{Hex, Uploaded};
        let (_dir, s) = store();
        let session = [0x6a; 16];
        let plan = sample_fold_plan();
        s.append_session_wal(session, b"retained").unwrap();
        s.put_writer_fold_plan(session, &plan, &[]).unwrap();
        s.put_session_cas_intent_v3(session, b"intent").unwrap();
        let proof = Uploaded {
            object_id: Hex(plan.objects[0].object_id),
            batch_id: Hex([2; 16]),
            receipt: Hex([3; 16]),
        };
        s.put_session_upload_receipt_v3(session, &proof).unwrap();
        s.inner.with_conn(|c| c.execute_batch("CREATE TRIGGER fail_replan BEFORE INSERT ON session_writer_schedule BEGIN SELECT RAISE(ABORT,'rollback'); END;")).unwrap();
        assert!(s
            .replan_expired_session_fold_v3(session, &plan, b"replan", 300_000)
            .is_err());
        assert_eq!(
            s.pending_writer_fold_plan(session).unwrap(),
            Some(plan.clone())
        );
        assert!(s.session_cas_intent_v3(session).unwrap().is_some());
        assert_eq!(s.session_upload_receipts_v3(session).unwrap(), vec![proof]);
        s.inner
            .with_conn(|c| c.execute_batch("DROP TRIGGER fail_replan"))
            .unwrap();
        s.replan_expired_session_fold_v3(session, &plan, b"replan", 300_000)
            .unwrap();
        assert!(s.pending_writer_fold_plan(session).unwrap().is_none());
        assert!(s.session_cas_intent_v3(session).unwrap().is_none());
        assert!(s.session_upload_receipts_v3(session).unwrap().is_empty());
        assert_eq!(
            s.writer_fold_recovery_journal(session).unwrap(),
            Some(b"replan".to_vec())
        );
        assert_eq!(s.writer_schedule(session).unwrap(), Some((300_000, 250)));
        assert_eq!(s.read_session_wal(session, 1, 1).unwrap(), b"retained");
    }

    #[test]
    fn fold_completion_retains_open_slab_and_advances_watermarks_atomically() {
        let (_dir, s) = store();
        let session = [0x69; 16];
        let plan = sample_fold_plan();
        for bytes in [b"one".as_slice(), b"two", b"three", b"four", b"five"] {
            s.append_session_wal(session, bytes).unwrap();
        }
        s.put_writer_uploaded_through(session, 5).unwrap();
        s.put_writer_fold_plan(session, &plan, &[]).unwrap();
        assert!(s.complete_writer_fold_plan(session, [0; 32]).is_err());
        assert!(s.writer_fold_watermarks(session).unwrap().is_none());
        s.complete_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        assert_eq!(
            s.writer_fold_watermarks(session).unwrap(),
            Some(WriterFoldWatermarks {
                covered_through: 4,
                retention_floor: 3,
                completed_token_seq: 19,
                completed_header_hash: plan.token_header_hash,
            })
        );
        assert!(s.pending_writer_fold_plan(session).unwrap().is_none());
        assert_eq!(
            session_wal_rows(&s, session),
            vec![
                (3, b"three".to_vec()),
                (4, b"four".to_vec()),
                (5, b"five".to_vec())
            ]
        );
        assert_eq!(s.writer_uploaded_through(session).unwrap(), Some(5));
        s.complete_writer_fold_plan(session, plan.token_header_hash)
            .unwrap();
        assert_eq!(s.append_session_wal(session, b"six").unwrap(), 6);
    }

    #[test]
    fn fold_completion_failure_rolls_back_watermarks_pruning_and_plan() {
        let (_dir, s) = store();
        let session = [0x6A; 16];
        let plan = sample_fold_plan();
        s.put_writer_fold_plan(
            session,
            &plan,
            &[(1, b"one".to_vec()), (3, b"three".to_vec())],
        )
        .unwrap();
        s.inner.with_conn_fenced(|conn| conn.execute_batch("CREATE TRIGGER refuse_fold_completion BEFORE UPDATE ON writer_fold_state WHEN NEW.pending_fold IS NULL BEGIN SELECT RAISE(ABORT, 'injected completion failure'); END")).unwrap();
        assert!(s
            .complete_writer_fold_plan(session, plan.token_header_hash)
            .is_err());
        assert!(s.writer_fold_watermarks(session).unwrap().is_none());
        assert!(s.writer_uploaded_through(session).unwrap().is_none());
        assert_eq!(s.pending_writer_fold_plan(session).unwrap(), Some(plan));
        assert_eq!(
            session_wal_rows(&s, session),
            vec![(1, b"one".to_vec()), (3, b"three".to_vec())]
        );
    }

    #[test]
    fn fallback_records_and_plan_rollback_on_conflict() {
        let (_dir, s) = store();
        let session = [0x6B; 16];
        let plan = sample_fold_plan();
        s.append_session_wal(session, b"one").unwrap();
        assert!(s
            .put_writer_fold_plan(
                session,
                &plan,
                &[(3, b"three".to_vec()), (1, b"wrong".to_vec())]
            )
            .is_err());
        assert!(s.pending_writer_fold_plan(session).unwrap().is_none());
        assert_eq!(session_wal_rows(&s, session), vec![(1, b"one".to_vec())]);
        s.put_writer_fold_plan(session, &plan, &[(3, b"three".to_vec())])
            .unwrap();
        s.put_writer_fold_plan(session, &plan, &[(3, b"three".to_vec())])
            .unwrap();
        let mut replacement = plan.clone();
        replacement.objects[0].key_epoch += 1;
        assert!(s
            .put_writer_fold_plan(session, &replacement, &[(4, b"four".to_vec())])
            .is_err());
        assert_eq!(s.pending_writer_fold_plan(session).unwrap(), Some(plan));
        assert_eq!(session_wal_rows(&s, session).len(), 2);
    }

    #[test]
    fn completed_tail_survives_plan_discard_with_original_epoch() {
        let (_dir, s) = store();
        let session = [0x6C; 16];
        let tail = sample_completed_tail(session);
        s.put_pending_tail_claim(&tail.claim).unwrap();
        s.complete_tail_upload(&tail).unwrap();
        s.complete_tail_upload(&tail).unwrap();
        s.put_writer_fold_plan(session, &sample_fold_plan(), &[])
            .unwrap();
        assert!(s.discard_writer_fold_plan(session, [0; 32]).is_err());
        s.discard_writer_fold_plan(session, sample_fold_plan().token_header_hash)
            .unwrap();
        assert!(s.pending_writer_fold_plan(session).unwrap().is_none());
        assert_eq!(
            s.completed_tail_uploads(session).unwrap(),
            vec![tail.clone()]
        );
        let mut changed = tail.clone();
        changed.claim.key_epoch = 4;
        assert!(s.complete_tail_upload(&changed).is_err());
        assert_eq!(
            s.completed_tail_uploads(session).unwrap(),
            vec![tail.clone()]
        );
        s.clear_completed_tail_upload(session, tail.claim.object_id)
            .unwrap();
        assert!(s.completed_tail_uploads(session).unwrap().is_empty());
    }

    #[test]
    fn completed_tail_insert_failure_keeps_pending_claim() {
        let (_dir, s) = store();
        let tail = sample_completed_tail([0x6D; 16]);
        s.put_pending_tail_claim(&tail.claim).unwrap();
        s.inner.with_conn_fenced(|conn| conn.execute_batch("CREATE TRIGGER refuse_completed_tail BEFORE INSERT ON completed_tail_uploads BEGIN SELECT RAISE(ABORT, 'injected tail failure'); END")).unwrap();
        assert!(s.complete_tail_upload(&tail).is_err());
        assert_eq!(
            s.pending_tail_claim(tail.claim.session_ref).unwrap(),
            Some(tail.claim.clone())
        );
        assert!(s
            .completed_tail_uploads(tail.claim.session_ref)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn pending_tail_claim_survives_reopen_until_explicit_clear() {
        let (dir, store) = store();
        let claim = PendingTailClaimRow {
            session_ref: [0x41; 16],
            claim_seq: 9,
            first_seq: 11,
            last_seq: 14,
            object_id: [0x42; 16],
            wire_len: 8192,
            wire_b3: [0x43; 32],
            account_generation: 7,
            key_epoch: 3,
        };
        store.put_pending_tail_claim(&claim).unwrap();
        drop(store);

        let descriptor = StorageDescriptor {
            module_id: "engram-test".to_string(),
            storage_namespace: "engram".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().to_string(),
            },
        };
        let reopened = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            reopened.pending_tail_claim(claim.session_ref).unwrap(),
            Some(claim.clone())
        );
        reopened
            .clear_pending_tail_claim(claim.session_ref)
            .unwrap();
        assert_eq!(
            reopened.pending_tail_claim(claim.session_ref).unwrap(),
            None
        );
    }

    fn enrollment_ceremony() -> (EnrollmentChallengeRow, EnrollmentIntentRow) {
        let challenge = EnrollmentChallengeRow {
            challenge_id: [1; 32],
            account_id: [2; 16],
            request_digest: [3; 32],
            request_blob: vec![4],
            challenge_blob: vec![5],
            responder_ephemeral_secret: [6; 32],
            transcript_hash: [7; 32],
            responder_signing_public: [8; 32],
            created_at: unix_now(),
            expires_at: unix_now() + 900,
        };
        let intent = EnrollmentIntentRow {
            challenge_id: challenge.challenge_id,
            account_id: challenge.account_id,
            request_digest: challenge.request_digest,
            request_blob: challenge.request_blob.clone(),
            challenge_blob: challenge.challenge_blob.clone(),
            responder_ephemeral_secret: challenge.responder_ephemeral_secret,
            transcript_hash: challenge.transcript_hash,
            responder_signing_public: challenge.responder_signing_public,
            initiator_signing_public: [9; 32],
            initiator_ephemeral_public: [10; 32],
            expected_head: [11; 32],
            expected_seq: 4,
            new_pseudonym: [12; 16],
            record_wire: vec![13],
            created_at: unix_now(),
            expires_at: unix_now() + 900,
        };
        (challenge, intent)
    }

    #[test]
    fn enrollment_intent_requires_and_matches_the_consumed_challenge() {
        let (_dir, s) = store();
        let (challenge, intent) = enrollment_ceremony();
        assert!(
            s.put_enrollment_intent(&intent).is_err(),
            "absent challenge consumed"
        );
        assert!(s.enrollment_intent(intent.challenge_id).unwrap().is_none());
        s.put_enrollment_challenge(&challenge).unwrap();
        let mut other = intent.clone();
        other.transcript_hash[0] ^= 1;
        assert!(
            s.put_enrollment_intent(&other).is_err(),
            "different transcript consumed"
        );
        assert_eq!(
            s.enrollment_challenge(challenge.challenge_id).unwrap(),
            Some(challenge)
        );
    }

    #[test]
    fn enrollment_intent_retry_checks_the_entire_ceremony() {
        let (_dir, s) = store();
        let (challenge, intent) = enrollment_ceremony();
        s.put_enrollment_challenge(&challenge).unwrap();
        s.put_enrollment_intent(&intent).unwrap();
        for field in 0..15 {
            let mut other = intent.clone();
            match field {
                0 => other.account_id[0] ^= 1,
                1 => other.request_digest[0] ^= 1,
                2 => other.request_blob.push(1),
                3 => other.challenge_blob.push(1),
                4 => other.responder_ephemeral_secret[0] ^= 1,
                5 => other.transcript_hash[0] ^= 1,
                6 => other.responder_signing_public[0] ^= 1,
                7 => other.initiator_signing_public[0] ^= 1,
                8 => other.initiator_ephemeral_public[0] ^= 1,
                9 => other.expected_head[0] ^= 1,
                10 => other.expected_seq += 1,
                11 => other.new_pseudonym[0] ^= 1,
                12 => other.record_wire.push(1),
                13 => other.created_at += 1,
                _ => other.expires_at += 1,
            }
            assert!(
                s.put_enrollment_intent(&other).is_err(),
                "rebound field {field}"
            );
            assert_eq!(
                s.enrollment_intent(intent.challenge_id).unwrap(),
                Some(intent.clone())
            );
        }
    }

    #[test]
    fn enrollment_challenge_consumes_into_one_idempotent_intent() {
        let (_dir, s) = store();
        let (challenge, intent) = enrollment_ceremony();
        s.put_enrollment_challenge(&challenge).unwrap();
        assert_eq!(
            s.enrollment_challenge(challenge.challenge_id).unwrap(),
            Some(challenge)
        );
        s.put_enrollment_intent(&intent).unwrap();
        assert!(s.enrollment_challenge([1; 32]).unwrap().is_none());
        assert_eq!(s.enrollment_intent([1; 32]).unwrap(), Some(intent.clone()));
        s.put_enrollment_intent(&intent).unwrap();
        let mut conflicting = intent;
        conflicting.record_wire = vec![14];
        assert!(s.put_enrollment_intent(&conflicting).is_err());
    }

    #[test]
    fn v2_publication_resume_rows_are_exact_and_migration_drops_client_gc_state() {
        let (_dir, store) = store();
        // Scheduled-verify migrations must preserve v2 publication-resume rows
        // while advancing the schema.
        assert_eq!(
            store.schema_head().unwrap(),
            EngramStore::binary_schema_head()
        );
        let dropped = store
            .inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('gc_plan_wal','gc_sweeps','gc_preview_walk','gc_preview_walk_pages','gc_preview_cadence','gc_preview_walk_consumers','pending_control_appends') ORDER BY name",
                )?;
                let names = statement
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(names)
            })
            .unwrap();
        assert!(dropped.is_empty());

        let attempt = PublicationAttemptRow {
            generation_seq: 7,
            pub_id: [0xA1; 16],
            attempt: 0,
        };
        store.put_publication_attempt(&attempt).unwrap();
        store.put_publication_attempt(&attempt).unwrap();
        assert_eq!(store.publication_attempt(7).unwrap(), Some(attempt));
        let rotated = store
            .rotate_publication_attempt(7, [0xA1; 16], [0xA2; 16])
            .unwrap();
        assert_eq!(rotated.pub_id, [0xA2; 16]);
        assert_eq!(rotated.attempt, 1);
        assert!(store
            .rotate_publication_attempt(7, [0xA1; 16], [0xA3; 16])
            .is_err());

        store
            .put_publication_replan_exclusions(&[[0xB1; 16], [0xB2; 16]])
            .unwrap();
        store
            .put_publication_replan_exclusions(&[[0xB1; 16]])
            .unwrap();
        assert_eq!(
            store.publication_replan_exclusions().unwrap(),
            vec![[0xB1; 16], [0xB2; 16]]
        );

        let reservation = PublicationReservationRow {
            pub_id: [1; 16],
            bytes: 42,
            expires_at: 99,
        };
        store.put_publication_reservation(&reservation).unwrap();
        store.put_publication_reservation(&reservation).unwrap();
        assert_eq!(
            store.publication_reservation([1; 16]).unwrap(),
            Some(reservation)
        );

        let batch = PublicationClaimBatchRow {
            pub_id: [1; 16],
            batch_seq: 0,
            claims_json: br#"[{"object":"one"}]"#.to_vec(),
            reply_json: br#"{"ok":"claimed"}"#.to_vec(),
        };
        store.put_publication_claim_batch(&batch).unwrap();
        store.put_publication_claim_batch(&batch).unwrap();
        assert_eq!(
            store.publication_claim_batches([1; 16]).unwrap(),
            vec![batch.clone()]
        );
        let mut conflicting = batch;
        conflicting.reply_json = br#"{"ok":"different"}"#.to_vec();
        assert!(store.put_publication_claim_batch(&conflicting).is_err());
    }

    #[test]
    fn v3_publication_receipts_and_sources_are_durable_immutable_and_scoped() {
        let (dir, s) = store();
        for id in [1, 2] {
            s.put_publication_sources([id; 16], b"[]").unwrap();
            s.mark_publication_reserved([id; 16]).unwrap();
            s.mark_publication_reserved([id; 16]).unwrap();
            s.put_publication_upload_receipt([id; 16], [3; 16], [4; 16])
                .unwrap();
            s.put_publication_upload_receipt([id; 16], [3; 16], [4; 16])
                .unwrap();
        }
        assert!(s
            .put_publication_upload_receipt([1; 16], [3; 16], [5; 16])
            .is_err());
        assert!(s.put_publication_sources([1; 16], b"[1]").is_err());
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert!(s.publication_reserved([1; 16]).unwrap());
        assert_eq!(
            s.publication_upload_receipts([1; 16]).unwrap(),
            BTreeMap::from([([3; 16], [4; 16])])
        );
        assert_eq!(
            s.publication_sources([2; 16]).unwrap(),
            Some(b"[]".to_vec())
        );
    }

    #[test]
    fn v3_publication_receipts_follow_rotation_retirement_unenroll_and_purge() {
        for cleanup in ["rotate", "retire", "unenroll", "purge"] {
            let (_dir, s) = store();
            let seq = seed_generation(&s, 1);
            seed_publication(&s, seq, 2);
            for id in [1, 2] {
                s.put_publication_sources([id; 16], b"[]").unwrap();
                s.put_publication_upload_receipt([id; 16], [3; 16], [4; 16])
                    .unwrap();
            }
            match cleanup {
                "rotate" => {
                    s.rotate_publication_attempt(seq, [2; 16], [5; 16]).unwrap();
                }
                "retire" => s.delete_generation(seq, "test").unwrap(),
                "unenroll" => s.clear_for_unenroll().unwrap(),
                _ => s.mark_cloud_purged().unwrap(),
            }
            assert!(
                s.publication_sources([2; 16]).unwrap().is_none(),
                "{cleanup}"
            );
            assert!(
                s.publication_upload_receipts([2; 16]).unwrap().is_empty(),
                "{cleanup}"
            );
            if cleanup != "rotate" {
                assert!(
                    s.publication_sources([1; 16]).unwrap().is_none(),
                    "{cleanup}"
                );
                assert!(
                    s.publication_upload_receipts([1; 16]).unwrap().is_empty(),
                    "{cleanup}"
                );
            }
        }
    }

    #[test]
    fn f1_receipt_completion_is_atomic_and_survives_restart() {
        use engram_core::cloud::v3::session::{Hex, Uploaded};
        let (dir, s) = store();
        let tail = sample_completed_tail([0xc1; 16]);
        let proof = Uploaded {
            object_id: Hex(tail.claim.object_id),
            batch_id: Hex([2; 16]),
            receipt: Hex([3; 16]),
        };
        s.put_pending_tail_claim(&tail.claim).unwrap();
        s.inner.with_conn(|c| c.execute_batch("CREATE TRIGGER fail_completed BEFORE INSERT ON completed_tail_uploads BEGIN SELECT RAISE(ABORT,'test rollback'); END;")).unwrap();
        assert!(s.complete_tail_upload_v3(&tail, Some(&proof)).is_err());
        assert!(s
            .session_upload_receipts_v3(tail.claim.session_ref)
            .unwrap()
            .is_empty());
        assert!(s
            .pending_tail_claim(tail.claim.session_ref)
            .unwrap()
            .is_some());
        s.inner
            .with_conn(|c| c.execute_batch("DROP TRIGGER fail_completed"))
            .unwrap();
        s.complete_tail_upload_v3(&tail, Some(&proof)).unwrap();
        s.put_session_cas_intent_v3(tail.claim.session_ref, b"signed request only")
            .unwrap();
        s.append_session_wal(tail.claim.session_ref, b"local")
            .unwrap();
        drop(s);
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(
            s.session_upload_receipts_v3(tail.claim.session_ref)
                .unwrap(),
            vec![proof]
        );
        assert_eq!(
            s.completed_tail_uploads(tail.claim.session_ref).unwrap(),
            vec![tail.clone()]
        );
        assert!(s
            .session_cas_intent_v3(tail.claim.session_ref)
            .unwrap()
            .is_some());
        assert!(s
            .session_written_at_v3(tail.claim.session_ref)
            .unwrap()
            .is_some());
    }

    #[test]
    fn f1_cas_intent_and_confirmation_commit_together() {
        let (_dir, s) = store();
        let session = [0xc2; 16];
        s.put_session_cas_intent_v3(session, b"request").unwrap();
        assert!(s.put_session_cas_intent_v3(session, b"different").is_err());
        assert!(s
            .complete_session_cas_v3(session, b"different", [3; 16], 1, &[[4; 16]], b"coverage")
            .is_err());
        assert!(s.session_protected_union(session).unwrap().is_none());
        assert!(s.session_cas_intent_v3(session).unwrap().is_some());
        s.complete_session_cas_v3(session, b"request", [3; 16], 1, &[[4; 16]], b"coverage")
            .unwrap();
        assert!(s.session_cas_intent_v3(session).unwrap().is_none());
        assert_eq!(
            s.session_protected_union(session)
                .unwrap()
                .unwrap()
                .token_object_id,
            [3; 16]
        );
        assert_eq!(
            s.writer_fold_recovery_journal(session).unwrap(),
            Some(b"coverage".to_vec())
        );
    }

    #[test]
    fn f1_cas_refusal_records_retry_and_invalidates_receipts_atomically() {
        use engram_core::cloud::v3::session::{Hex, Uploaded};
        for action in [
            SessionCasRetryV3::FreshToken,
            SessionCasRetryV3::FreshClaims,
        ] {
            let (_dir, s) = store();
            let session = [0xc7; 16];
            let token = [0xc8; 16];
            let tail = sample_completed_tail(session);
            let proof = Uploaded {
                object_id: Hex(tail.claim.object_id),
                batch_id: Hex([2; 16]),
                receipt: Hex([3; 16]),
            };
            s.put_pending_tail_claim(&tail.claim).unwrap();
            s.complete_tail_upload_v3(&tail, Some(&proof)).unwrap();
            s.put_session_upload_receipt_v3(
                session,
                &Uploaded {
                    object_id: Hex(token),
                    ..proof.clone()
                },
            )
            .unwrap();
            s.append_session_wal(session, b"retained").unwrap();
            s.put_session_cas_intent_v3(session, b"request").unwrap();
            assert!(s
                .record_session_cas_refusal_v3(session, b"stale", token, action)
                .is_err());
            s.inner.with_conn(|c| c.execute_batch("CREATE TRIGGER fail_retry BEFORE INSERT ON session_writer_schedule BEGIN SELECT RAISE(ABORT,'test rollback'); END;")).unwrap();
            assert!(s
                .record_session_cas_refusal_v3(session, b"request", token, action)
                .is_err());
            assert_eq!(s.session_upload_receipts_v3(session).unwrap().len(), 2);
            assert!(s.session_cas_intent_v3(session).unwrap().is_some());
            assert_eq!(s.completed_tail_uploads(session).unwrap(), vec![tail]);
            s.inner
                .with_conn(|c| c.execute_batch("DROP TRIGGER fail_retry"))
                .unwrap();
            s.record_session_cas_refusal_v3(session, b"request", token, action)
                .unwrap();
            assert!(s.session_cas_intent_v3(session).unwrap().is_none());
            assert_eq!(s.writer_schedule(session).unwrap(), Some((0, 250)));
            if action == SessionCasRetryV3::FreshClaims {
                assert!(s.session_upload_receipts_v3(session).unwrap().is_empty());
                assert!(s.completed_tail_uploads(session).unwrap().is_empty());
            } else {
                assert_eq!(s.session_upload_receipts_v3(session).unwrap(), vec![proof]);
            }
            assert_eq!(s.session_wal_watermark(session).unwrap(), 1);
        }
    }

    #[test]
    fn f1_session_authority_is_cleared_on_unenroll_purge_and_scoped_clear() {
        use engram_core::cloud::v3::session::{Hex, Uploaded};
        for cleanup in ["unenroll", "mark_purged", "purge", "scoped_clear"] {
            let (_dir, s) = store();
            let session = [0xc3; 16];
            s.put_session_upload_receipt_v3(
                session,
                &Uploaded {
                    object_id: Hex([1; 16]),
                    batch_id: Hex([2; 16]),
                    receipt: Hex([3; 16]),
                },
            )
            .unwrap();
            s.put_session_cas_intent_v3(session, b"request").unwrap();
            s.append_session_wal(session, b"local").unwrap();
            match cleanup {
                "unenroll" => s.clear_for_unenroll().unwrap(),
                "mark_purged" => s.mark_cloud_purged().unwrap(),
                "purge" => {
                    s.put_pending_purge(PendingPurge {
                        account_id: [4; 16],
                    })
                    .unwrap();
                    s.complete_pending_purge([4; 16]).unwrap();
                }
                _ => s.clear_session_authority_v3(session).unwrap(),
            }
            assert!(
                s.session_upload_receipts_v3(session).unwrap().is_empty(),
                "{cleanup}"
            );
            assert!(
                s.session_cas_intent_v3(session).unwrap().is_none(),
                "{cleanup}"
            );
            assert!(
                s.session_written_at_v3(session).unwrap().is_none(),
                "{cleanup}"
            );
        }
    }

    #[test]
    fn rotating_publication_attempt_removes_abandoned_reservation_and_claim_batches() {
        let (_dir, store) = store();
        let pub_id = [0xA1; 16];
        store
            .put_publication_attempt(&PublicationAttemptRow {
                generation_seq: 7,
                pub_id,
                attempt: 0,
            })
            .unwrap();
        store
            .put_publication_reservation(&PublicationReservationRow {
                pub_id,
                bytes: 42,
                expires_at: 99,
            })
            .unwrap();
        store
            .put_publication_claim_batch(&PublicationClaimBatchRow {
                pub_id,
                batch_seq: 0,
                claims_json: br#"[{"object":"abandoned"}]"#.to_vec(),
                reply_json: br#"{"ok":"claimed"}"#.to_vec(),
            })
            .unwrap();

        store
            .rotate_publication_attempt(7, pub_id, [0xA2; 16])
            .unwrap();

        assert!(store.publication_reservation(pub_id).unwrap().is_none());
        assert!(store.publication_claim_batches(pub_id).unwrap().is_empty());
    }

    fn claim_batch(pub_id: [u8; 16], batch_seq: u64) -> PublicationClaimBatchRow {
        PublicationClaimBatchRow {
            pub_id,
            batch_seq,
            claims_json: format!(r#"[{{"batch":{batch_seq}}}]"#).into_bytes(),
            reply_json: br#"{"ok":"claimed"}"#.to_vec(),
        }
    }

    #[test]
    fn claim_batch_upload_marker_is_scoped_to_its_publication() {
        let (_dir, store) = store();
        let pub_a = [0xA1; 16];
        let pub_b = [0xB1; 16];
        for pub_id in [pub_a, pub_b] {
            for batch_seq in 0..2 {
                store
                    .put_publication_claim_batch(&claim_batch(pub_id, batch_seq))
                    .unwrap();
            }
        }
        assert!(store
            .publication_uploaded_claim_batches(pub_a)
            .unwrap()
            .is_empty());

        store
            .mark_publication_claim_batch_uploaded(pub_a, 0, 1_000)
            .unwrap();
        // Marking twice keeps the first confirmation time and is not an error.
        store
            .mark_publication_claim_batch_uploaded(pub_a, 0, 2_000)
            .unwrap();
        assert_eq!(
            store.publication_uploaded_claim_batches(pub_a).unwrap(),
            std::collections::BTreeSet::from([0])
        );
        // The same batch sequence number under another publication is a
        // different batch; A's confirmation says nothing about B's objects.
        assert!(
            store
                .publication_uploaded_claim_batches(pub_b)
                .unwrap()
                .is_empty(),
            "a marker for one publication must never make another skip its batch"
        );
        // Re-putting the identical claim batch (what a resumed publish does
        // not do, but a replayed write could) must not erase the marker.
        store
            .put_publication_claim_batch(&claim_batch(pub_a, 0))
            .unwrap();
        assert_eq!(
            store.publication_uploaded_claim_batches(pub_a).unwrap(),
            std::collections::BTreeSet::from([0])
        );
        // A batch that was never durably claimed cannot be marked uploaded.
        assert!(store
            .mark_publication_claim_batch_uploaded([0xC1; 16], 0, 1_000)
            .is_err());
        assert!(store
            .mark_publication_claim_batch_uploaded(pub_a, 9, 1_000)
            .is_err());
    }

    #[test]
    fn claim_batch_upload_marker_is_removed_with_its_batch_on_every_deletion_path() {
        let (_dir, store) = store();
        let completed = [0xA1; 16];
        let rotated = [0xA2; 16];
        let untouched = [0xA3; 16];
        store
            .put_publication_attempt(&PublicationAttemptRow {
                generation_seq: 7,
                pub_id: rotated,
                attempt: 0,
            })
            .unwrap();
        for pub_id in [completed, rotated, untouched] {
            store
                .put_publication_claim_batch(&claim_batch(pub_id, 0))
                .unwrap();
            store
                .mark_publication_claim_batch_uploaded(pub_id, 0, 1_000)
                .unwrap();
        }

        let completed_seq = seed_generation(&store, 0xA1);
        // The live completion path clears the batch together with its generation.
        store
            .complete_publication(completed_seq, 0, 0, 1, [0; 16])
            .unwrap();
        // An expired reservation abandons its publication id by rotation.
        store
            .rotate_publication_attempt(7, rotated, [0xA4; 16])
            .unwrap();

        for pub_id in [completed, rotated] {
            assert!(store
                .publication_uploaded_claim_batches(pub_id)
                .unwrap()
                .is_empty());
            // A batch re-claimed under the same id after its deletion starts
            // unconfirmed: nothing of the old marker survives the old row.
            store
                .put_publication_claim_batch(&claim_batch(pub_id, 0))
                .unwrap();
            assert!(store
                .publication_uploaded_claim_batches(pub_id)
                .unwrap()
                .is_empty());
        }
        assert_eq!(
            store.publication_uploaded_claim_batches(untouched).unwrap(),
            std::collections::BTreeSet::from([0]),
            "deleting one publication's batches must leave another's markers"
        );
    }

    fn seed_generation(s: &EngramStore, id: u8) -> u64 {
        s.record_generation_full(
            s.reserve_generation().unwrap(),
            [id; 16],
            [id; 32],
            [id; 16],
            0,
            ChunkPolicy::ContentDefined,
            1,
            1,
            &[],
            None,
        )
        .unwrap()
    }

    fn seed_publication(s: &EngramStore, seq: u64, id: u8) {
        s.put_publication_attempt(&PublicationAttemptRow {
            generation_seq: seq,
            pub_id: [id; 16],
            attempt: 1,
        })
        .unwrap();
        s.put_publication_reservation(&PublicationReservationRow {
            pub_id: [id; 16],
            bytes: 1,
            expires_at: 100,
        })
        .unwrap();
        s.put_publication_claim_batch(&claim_batch([id; 16], 0))
            .unwrap();
    }

    #[test]
    fn publication_progress_uses_one_select_for_many_generations() {
        let (_dir, store) = store();
        for id in 1..=16 {
            let seq = seed_generation(&store, id);
            seed_publication(&store, seq, id);
            for batch_seq in 1..4 {
                store
                    .put_publication_claim_batch(&claim_batch([id; 16], batch_seq))
                    .unwrap();
            }
            store
                .mark_publication_claim_batch_uploaded([id; 16], 0, 1)
                .unwrap();
            store
                .mark_publication_claim_batch_uploaded([id; 16], 1, 1)
                .unwrap();
        }

        let select_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = select_count.clone();
        store
            .inner
            .with_conn(|conn| {
                conn.authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
                    if matches!(context.action, rusqlite::hooks::AuthAction::Select) {
                        observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    rusqlite::hooks::Authorization::Allow
                }));
                Ok(())
            })
            .unwrap();

        let progress = store.publication_progress(10).unwrap();
        assert_eq!(progress.len(), 16);
        assert!(progress.iter().all(|row| row.claimed_batches == 4));
        assert!(progress.iter().all(|row| row.uploaded_batches == 2));
        assert_eq!(
            select_count.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "publication progress should be derived by one SELECT regardless of generation count"
        );
    }

    #[test]
    fn retirement_cleans_rotated_publication_and_preserves_live_restore() {
        let (_dir, s) = store();
        let seq = seed_generation(&s, 1);
        seed_publication(&s, seq, 2);
        s.create_restore_unit_run(&RestoreUnitRow {
            run_id: [3; 16],
            kind: "session".into(),
            unit_id: "unit".into(),
            generation: seq,
            command_id: [4; 16],
            participant_plan_digest: Some([5; 32]),
            state: "persisted".into(),
            owner_outcomes_json: b"[]".to_vec(),
            created_at: 1,
        })
        .unwrap();
        s.delete_generation(seq, "test").unwrap();
        assert!(s.publication_attempt(seq).unwrap().is_none());
        assert!(s.publication_reservation([2; 16]).unwrap().is_none());
        assert!(s.publication_claim_batches([2; 16]).unwrap().is_empty());
        assert_eq!(
            s.restore_unit_run([3; 16]).unwrap().unwrap().command_id,
            [4; 16]
        );
    }

    #[test]
    fn publication_completion_cleans_bookkeeping_and_replay_cannot_rewind() {
        let (_dir, s) = store();
        let seq = seed_generation(&s, 1);
        seed_publication(&s, seq, 2);
        s.put_publication_replan_exclusions(&[[3; 16]]).unwrap();
        s.complete_publication(seq, 7, 8, 9, [9; 16]).unwrap();
        assert!(s.publication_attempt(seq).unwrap().is_none());
        assert!(s.publication_reservation([2; 16]).unwrap().is_none());
        assert!(s.publication_claim_batches([2; 16]).unwrap().is_empty());
        assert!(s.publication_replan_exclusions().unwrap().is_empty());
        assert!(s.complete_publication(seq, 0, 0, 0, [0; 16]).is_err());
        assert_eq!(s.journal_cursor().unwrap(), (9, [9; 16]));
        assert!(s.delete_generation(seq, "test").is_err());
    }

    #[test]
    fn capture_phase_records_running_not_success() {
        let (_dir, s) = store();
        assert!(s.capture_attempt().unwrap().is_none());
        s.record_capture_phase("staging").unwrap();
        assert_eq!(
            s.capture_attempt()
                .unwrap()
                .unwrap()
                .outcome_code
                .as_deref(),
            Some("running")
        );
    }

    #[test]
    fn read_errors_are_not_absence() {
        let (_dir, s) = store();
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("DROP TABLE generations; DROP TABLE journal_chain; DROP TABLE root_store; DROP TABLE session_watermarks; DROP TABLE writer_claim_watermarks; DROP TABLE session_roots; DROP TABLE lease_state; DROP TABLE writer_upload_watermarks;")?;
            Ok(())
        }).unwrap();

        assert!(s.publication_head_before(2).is_err());
        assert!(s.generation(None).is_err());
        assert!(s.latest_capture_unix().is_err());
        assert!(s.journal_cursor().is_err());
        assert!(s.root_set().is_err());
        assert!(s.durable_watermark([0; 16]).is_err());
        assert!(s.writer_claim_seq([0; 16]).is_err());
        assert!(s.writer_uploaded_through([0; 16]).is_err());
        assert!(s.session_root([0; 16]).is_err());
        assert!(s
            .put_session_root(&SessionRootRow {
                session_ref: [0; 16],
                last_verified_token_hash: [0; 32],
                token_seq: 1
            })
            .is_err());
        assert!(s.get_lease_state([0; 16]).is_err());
    }

    #[test]
    fn generation_reservation_never_parents_an_unpublished_row() {
        let (_dir, s) = store();
        let first = seed_generation(&s, 1);
        let second = s.reserve_generation().unwrap();
        assert_eq!(second.parent_commit_hash(), None);
        let second_seq = second.device_seq();
        s.record_generation_full(
            second,
            [2; 16],
            [2; 32],
            [2; 16],
            0,
            ChunkPolicy::ContentDefined,
            1,
            1,
            &[],
            None,
        )
        .unwrap();
        s.delete_generation(first, "outage").unwrap();
        s.complete_publication(second_seq, 0, 0, 1, [1; 16])
            .unwrap();
        assert_eq!(
            s.reserve_generation().unwrap().parent_commit_hash(),
            Some([2; 32])
        );
    }

    #[test]
    fn upgrade_preserves_pending_control_witness_at_schema_35() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        let old = open_sqlite(&descriptor).unwrap();
        old.migrate(NS, migrations_before(36)).unwrap();
        old.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO pending_control_appends VALUES(1, ?1, 1)",
                params![vec![7u8; 100]],
            )?;
            Ok(())
        })
        .unwrap();
        drop(old);
        assert!(matches!(
            EngramStore::open(&descriptor),
            Err(EngramStoreError::PendingLegacyControlAppends)
        ));
        let old = open_sqlite(&descriptor).unwrap();
        old.with_conn(|conn| {
            assert_eq!(
                conn.query_row(
                    "SELECT control_record FROM pending_control_appends",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )?,
                vec![7; 100]
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn retirement_crash_child() {
        let Ok(dir) = std::env::var("ENGRAM_RETIREMENT_CRASH_DIR") else {
            return;
        };
        let s = EngramStore::open(&descriptor_at(std::path::Path::new(&dir))).unwrap();
        let seq = seed_generation(&s, 1);
        seed_publication(&s, seq, 2);
        s.delete_generation(seq, "crash_test").unwrap();
        panic!("crash hook was not reached");
    }

    #[test]
    fn retirement_crash_after_reservation_delete_preserves_retry_identity() {
        let dir = store_dir();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::retirement_crash_child"])
            .env("ENGRAM_RETIREMENT_CRASH_DIR", &dir)
            // A nested libtest banner must not split the parent's verdict line.
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("retirement crash child never reached its crash hook");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
        assert_eq!(status.code(), Some(73), "crash child: {stderr}");
        let s = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert!(s.generation(Some(1)).unwrap().is_some());
        assert_eq!(s.publication_attempt(1).unwrap().unwrap().pub_id, [2; 16]);
        assert!(s.publication_reservation([2; 16]).unwrap().is_some());
        assert_eq!(s.publication_claim_batches([2; 16]).unwrap().len(), 1);
        assert!(s
            .generation_retirement_tombstone([1; 32])
            .unwrap()
            .is_none());
    }

    #[test]
    fn corrupt_read_rows_return_errors_without_panicking() {
        let (_dir, s) = store();
        let seq = seed_generation(&s, 1);

        s.put_session_root(&SessionRootRow {
            session_ref: [1; 16],
            last_verified_token_hash: [1; 32],
            token_seq: 1,
        })
        .unwrap();
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE generations SET commit_hash=x'01'; UPDATE session_roots SET last_verified_token_hash=x'01'; INSERT INTO journal_chain VALUES(1, 1, x'01'); INSERT INTO lease_state(session_ref, state, last_token_hash, updated_at) VALUES(zeroblob(16), 'unknown', x'01', 1);")?;
            Ok(())
        }).unwrap();

        assert!(s.generation(None).is_err());
        assert!(s.generation(Some(seq)).is_err());
        assert!(s.list_unpublished_generations().is_err());
        assert!(s.journal_cursor().is_err());
        assert!(s.session_root([1; 16]).is_err());
        assert!(s.get_lease_state([0; 16]).is_err());
        assert!(s.lease_states().is_err());
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute("UPDATE lease_state SET state='active'", [])?;
                Ok(())
            })
            .unwrap();
        assert!(s.get_lease_state([0; 16]).is_err());
        assert!(s
            .put_session_root(&SessionRootRow {
                session_ref: [1; 16],
                last_verified_token_hash: [1; 32],
                token_seq: 2
            })
            .is_err());
    }

    #[test]
    fn published_history_bounds_decoding_and_preserves_aggregate_facts() {
        let (_dir, s) = store();
        for id in 1..=8 {
            let seq = seed_generation(&s, id);
            s.complete_publication(seq, 1, 1, seq, [id; 16]).unwrap();
        }
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("UPDATE generations SET created_at=device_seq * 10; UPDATE generations SET capture_skips_json=x'00' WHERE device_seq=1;")?;
            Ok(())
        }).unwrap();
        assert!(s.published_history(usize::MAX).is_err());
        let history = s.published_history(3).unwrap();
        assert_eq!(
            history
                .recent
                .iter()
                .map(|r| r.device_seq)
                .collect::<Vec<_>>(),
            vec![6, 7, 8]
        );
        assert_eq!(history.sample_count, 8);
        assert!(history.intervals_valid);
        assert_eq!(s.generation_pub_ids().unwrap().len(), 8);
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE generations SET created_at=20 WHERE device_seq=1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(!s.published_history(3).unwrap().intervals_valid);
    }

    #[test]
    fn published_history_status_sql_work_is_constant() {
        fn measured_status(s: &EngramStore) -> usize {
            let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let observed = counter.clone();
            s.inner
                .with_conn(|conn| {
                    conn.progress_handler(
                        1,
                        Some(move || {
                            observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            false
                        }),
                    );
                    Ok(())
                })
                .unwrap();
            let result = s.published_history(3);
            assert_eq!(s.generation(Some(1)).unwrap().unwrap().device_seq, 1);
            let stats = s.generation_stats().unwrap();
            assert!(stats.staged > 0);
            assert!(s.latest_capture_unix().unwrap() > 0);
            s.inner
                .with_conn(|conn| {
                    conn.progress_handler(0, None::<fn() -> bool>);
                    Ok(())
                })
                .unwrap();
            assert_eq!(result.unwrap().recent.len(), 3);
            counter.load(std::sync::atomic::Ordering::Relaxed)
        }
        let (_dir, s) = store();
        let seq = seed_generation(&s, 1);
        s.complete_publication(seq, 1, 1, seq, [1; 16]).unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE generations SET created_at=10 WHERE device_seq=1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        // Clone a valid payload in SQL so fixture creation does not dominate
        // the measurement. The progress callback observes the real status path,
        // including aggregate queries and each recent generation lookup.
        s.inner.with_conn_fenced(|conn| {
            for seq in 2..=100 {
                conn.execute("INSERT INTO generations (device_seq, pub_id, commit_hash, manifest_object_id, entry_count, staged_bytes, published, created_at) SELECT ?1, randomblob(16), commit_hash, manifest_object_id, entry_count, staged_bytes, published, ?1*10 FROM generations WHERE device_seq=1", params![seq])?;
            }
            Ok(())
        }).unwrap();
        let small = measured_status(&s);
        s.inner.with_conn_fenced(|conn| {
            for seq in 101..=10_000 {
                conn.execute("INSERT INTO generations (device_seq, pub_id, commit_hash, manifest_object_id, entry_count, staged_bytes, published, created_at) SELECT ?1, randomblob(16), commit_hash, manifest_object_id, entry_count, staged_bytes, published, ?1*10 FROM generations WHERE device_seq=1", params![seq])?;
            }
            Ok(())
        }).unwrap();
        let large = measured_status(&s);
        eprintln!("status SQLite VM steps: 100 rows={small}, 10000 rows={large}");
        assert!(
            large <= small + 100,
            "status SQL work grew with history: {small} -> {large}"
        );
        assert_eq!(s.published_history(3).unwrap().sample_count, 10_000);
        assert!(s.published_history(3).unwrap().intervals_valid);
    }

    #[test]
    fn published_history_backfill_and_transactional_neighbor_repairs() {
        let (_dir, s) = store();
        for id in 1..=5 {
            let seq = seed_generation(&s, id);
            s.complete_publication(seq, 1, 1, seq, [id; 16]).unwrap();
        }
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("UPDATE generations SET created_at=device_seq*10; UPDATE generations SET created_at=5 WHERE device_seq=3;
                DROP TRIGGER published_history_insert; DROP TRIGGER published_history_delete;
                DROP TRIGGER published_history_update_old; DROP TRIGGER published_history_update_new;
                DROP TABLE published_history_summary;")?;
            conn.execute_batch(include_str!("published_history.sql"))?;
            Ok(())
        }).unwrap();
        assert_eq!(s.published_history(3).unwrap().sample_count, 5);
        assert!(!s.published_history(3).unwrap().intervals_valid);
        let rolled_back = s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("UPDATE generations SET published=0 WHERE device_seq=3;")?;
            Err::<(), _>(store_conflict("injected rollback"))
        });
        assert!(rolled_back.is_err());
        assert!(!s.published_history(3).unwrap().intervals_valid);
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch("UPDATE generations SET published=0 WHERE device_seq=3;")?;
                Ok(())
            })
            .unwrap();
        assert_eq!(s.published_history(3).unwrap().sample_count, 4);
        assert!(s.published_history(3).unwrap().intervals_valid);
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("UPDATE generations SET published=1 WHERE device_seq=3; DELETE FROM generations WHERE device_seq=3;")?;
            Ok(())
        }).unwrap();
        assert!(s.published_history(3).unwrap().intervals_valid);
        assert_eq!(s.published_history(3).unwrap().sample_count, 4);
        s.clear_for_unenroll().unwrap();
        assert_eq!(s.published_history(3).unwrap().sample_count, 0);
        let seq = seed_generation(&s, 6);
        s.complete_publication(seq, 1, 1, seq, [6; 16]).unwrap();
        assert_eq!(s.published_history(3).unwrap().sample_count, 1);
        assert!(s.published_history(3).unwrap().intervals_valid);
    }

    #[test]
    fn published_history_neighbor_updates_match_full_history_oracle() {
        let (_dir, s) = store();
        for id in 1..=5 {
            let seq = seed_generation(&s, id);
            s.complete_publication(seq, 1, 1, seq, [id; 16]).unwrap();
        }
        fn check(s: &EngramStore) {
            let expected = s.inner.with_conn(|conn| {
                conn.query_row("SELECT COUNT(*), COALESCE(SUM(created_at <= previous), 0) = 0 FROM (SELECT created_at, LAG(created_at) OVER (ORDER BY device_seq) AS previous FROM generations WHERE published=1)", [], |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, bool>(1)?)))
            }).unwrap();
            let actual = s.published_history(3).unwrap();
            assert_eq!((actual.sample_count, actual.intervals_valid), expected);
        }
        for seq in [1, 5, 3, 2, 4] {
            for timestamp in [60, 0, 20, 10, 40, 30, 50] {
                s.inner
                    .with_conn_fenced(|conn| {
                        conn.execute(
                            "UPDATE generations SET created_at=?1 WHERE device_seq=?2",
                            params![timestamp, seq],
                        )?;
                        Ok(())
                    })
                    .unwrap();
                check(&s);
                for published in [0, 1] {
                    s.inner
                        .with_conn_fenced(|conn| {
                            conn.execute(
                                "UPDATE generations SET published=?1 WHERE device_seq=?2",
                                params![published, seq],
                            )?;
                            Ok(())
                        })
                        .unwrap();
                    check(&s);
                }
            }
        }
        for seq in [3, 1, 5, 2, 4] {
            s.inner
                .with_conn_fenced(|conn| {
                    conn.execute("DELETE FROM generations WHERE device_seq=?1", params![seq])?;
                    Ok(())
                })
                .unwrap();
            check(&s);
        }
        for seq in [3, 1, 5, 2, 4] {
            s.inner.with_conn_fenced(|conn| {
                conn.execute("INSERT INTO generations(device_seq,pub_id,commit_hash,manifest_object_id,entry_count,staged_bytes,published,created_at) VALUES(?1,randomblob(16),zeroblob(32),zeroblob(16),0,0,1,?1*10)", params![seq])?;
                Ok(())
            }).unwrap();
            check(&s);
        }
    }

    #[test]
    fn second_writer_is_rejected() {
        let (dir, s) = store();
        let second = EngramStore::open(&StorageDescriptor {
            module_id: "engram-test".to_string(),
            storage_namespace: "engram".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().to_string(),
            },
        });
        assert!(matches!(
            second,
            Err(EngramStoreError::Store(StoreError::Lease(_)))
        ));
        drop(s);
    }

    /// The KEEP rule is the auditable half of `clear_for_unenroll`: everything
    /// else is derived from `sqlite_master`, so a DROPPED table fails loudly,
    /// but widening what is kept would let account state survive an
    /// unenrolment with no error anywhere.
    ///
    /// Three arms, because the combination is what makes it non-vacuous: the
    /// prefix is what the store actually owns; the fixture must populate at
    /// least one account-owned table before clearing (or the check below proves
    /// nothing); and after clearing, every table that is neither store-owned
    /// nor the floored allocator is empty. The last arm enumerates from the
    /// schema, so a table added by a later migration is checked without anyone
    /// remembering to add it here.
    #[test]
    fn unenroll_keep_set_is_exactly_the_store_owned_tables() {
        assert_eq!(STORE_OWNED_TABLE_PREFIX, "cortexkit_");

        let (dir, s) = store();
        s.put_pending_purge(PendingPurge {
            account_id: [7u8; 16],
        })
        .unwrap();
        s.record_capture_attempt_with_cost(
            Some("nothing_to_capture"),
            None,
            None,
            None,
            CaptureCaller::Scheduler,
        )
        .ok();

        let counts = |s: &EngramStore| -> Vec<(String, i64)> {
            s.inner
                .with_conn_fenced(|conn| {
                    let mut names = Vec::new();
                    {
                        let mut st = conn.prepare(
                            "SELECT name FROM sqlite_master WHERE type='table' \
                             AND name NOT LIKE 'sqlite_%' ORDER BY name",
                        )?;
                        let mut rows = st.query([])?;
                        while let Some(row) = rows.next()? {
                            names.push(row.get::<_, String>(0)?);
                        }
                    }
                    let mut out = Vec::new();
                    for name in names {
                        let n: i64 = conn.query_row(
                            &format!("SELECT count(*) FROM \"{name}\""),
                            [],
                            |row| row.get(0),
                        )?;
                        out.push((name, n));
                    }
                    Ok(out)
                })
                .unwrap()
        };
        let account_owned = |name: &str| {
            !name.starts_with(STORE_OWNED_TABLE_PREFIX) && name != UNENROLL_FLOORED_TABLE
        };

        let before = counts(&s);
        assert!(
            before.iter().any(|(name, n)| *n > 0 && account_owned(name)),
            "fixture populated no account-owned table, so the check below proves nothing"
        );
        let store_owned_before: Vec<_> = before
            .into_iter()
            .filter(|(name, _)| name.starts_with(STORE_OWNED_TABLE_PREFIX))
            .collect();
        assert!(
            store_owned_before.iter().any(|(_, n)| *n > 0),
            "fixture populated no store-owned table"
        );

        s.clear_for_unenroll().unwrap();

        let after = counts(&s);
        let survivors: Vec<&(String, i64)> = after
            .iter()
            .filter(|(name, n)| *n > 0 && account_owned(name))
            .collect();
        assert!(
            survivors.is_empty(),
            "account state survived an unenrolment: {survivors:?}"
        );
        let store_owned_after: Vec<_> = after
            .into_iter()
            .filter(|(name, _)| name.starts_with(STORE_OWNED_TABLE_PREFIX))
            .collect();
        // Keeping just the lease row can hide an erased migration ledger.
        // Each store-owned table must retain its own rows, not merely leave
        // some other store-owned table populated.
        assert_eq!(
            store_owned_after, store_owned_before,
            "the store's own ledger must survive, or every migration re-runs"
        );
        // The floored table survives with its VALUE reset, which is a different
        // claim from "it has a row": a surviving high-water mark is the
        // sequence-reuse defect this floor exists to prevent.
        let floor: i64 = s
            .inner
            .with_conn_fenced(|conn| {
                conn.query_row(
                    &format!("SELECT reserved_through FROM {UNENROLL_FLOORED_TABLE} WHERE id=1"),
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(floor, 0, "the generation allocator must be floored to 0");
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn scheduled_verify_history_keeps_skips_apart_from_runs_and_prunes() {
        let (dir, store) = store();
        assert_eq!(store.last_scheduled_verify().unwrap(), None);
        let failed = ScheduledVerifyRow {
            attempted_at: 1_000,
            outcome: ScheduledVerifyOutcome::Failed,
            generation: Some(13),
            source: Some("cloud".into()),
            scope: Some("SAMPLED: 7 checked".into()),
            objects_checked: Some(7),
            encodings_json: Some(br#"{"raw":3,"zstd":4}"#.to_vec()),
            failure_count: 1,
            failures_json: Some(br#"[{"entry":"a"}]"#.to_vec()),
            skip_reason: None,
        };
        store.record_scheduled_verify(&failed).unwrap();
        let skipped = ScheduledVerifyRow {
            attempted_at: 2_000,
            outcome: ScheduledVerifyOutcome::Skipped,
            generation: None,
            source: None,
            scope: None,
            objects_checked: None,
            encodings_json: None,
            failure_count: 0,
            failures_json: None,
            skip_reason: Some("run guard busy".into()),
        };
        store.record_scheduled_verify(&skipped).unwrap();
        // The newest attempt is the skip; the newest RUN is still the failure,
        // which a later skip must not hide.
        assert_eq!(
            store.last_scheduled_verify().unwrap(),
            Some(skipped.clone())
        );
        assert_eq!(store.last_run_scheduled_verify().unwrap(), Some(failed));

        for at in 0..(SCHEDULED_VERIFY_HISTORY as u64 + 10) {
            let mut row = skipped.clone();
            row.attempted_at = 3_000 + at;
            store.record_scheduled_verify(&row).unwrap();
        }
        let kept: i64 = store
            .inner
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM scheduled_verify_runs", [], |row| {
                    row.get(0)
                })
            })
            .unwrap();
        // The history is bounded, plus the one retained run.
        assert_eq!(kept, SCHEDULED_VERIFY_HISTORY + 1);
        assert_eq!(
            store.last_scheduled_verify().unwrap().unwrap().attempted_at,
            3_000 + SCHEDULED_VERIFY_HISTORY as u64 + 9
        );
        assert_eq!(
            store
                .last_run_scheduled_verify()
                .unwrap()
                .unwrap()
                .attempted_at,
            1_000,
            "a burst of skipped retries must not prune away the last real verdict"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
