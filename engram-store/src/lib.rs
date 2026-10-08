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
//! - `staging_journal` — the §7 STAGED journal blob per publication
//!   (pub_id keyed; replaces the spike's loose journal.bin/journal.id
//!   file pair with a fenced, crash-safe row).
//! - `dedup_map` — the §5.3 digest→object cache blob (single row; the
//!   whole map seals as one object, exactly as the loose-file version).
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
//! - `capture_refusal_latch` — the durable count of rejected fleet captures and
//!   the generation position of the latest rejection;
//!   `capture_refusal_modules` keeps the latest module-level reasons.
//! - `gc_preview_walk` / `gc_preview_walk_pages` — the resumable, page-chained
//!   account inventory used by scheduled garbage collection.

use cortexkit_store::{open_sqlite, Migration, SqliteStore, StoreError};
use cortexkit_store_types::StorageDescriptor;
use rusqlite::{params, types::Type, OptionalExtension};
use std::collections::BTreeMap;

const NS: &str = "engram";

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn fixed_bytes<const N: usize>(value: Vec<u8>, label: &str) -> Result<[u8; N], rusqlite::Error> {
    value.try_into().map_err(|_| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(label)))
    })
}

mod archive_index_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        let text: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        serializer.serialize_str(&text)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(serde::de::Error::custom("invalid archive index hex"));
        }
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(serde::de::Error::custom))
            .collect()
    }
}

fn invalid_fold_data(message: &str) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(message)))
}

fn put_fold_bytes(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    bytes: &[u8],
) -> Result<(), rusqlite::Error> {
    let changed = conn.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)
         ON CONFLICT(session_ref) DO UPDATE SET pending_fold=excluded.pending_fold
         WHERE pending_fold IS NULL OR pending_fold=excluded.pending_fold",
        params![session_ref, bytes],
    )?;
    if changed != 1 {
        return Err(invalid_fold_data("pending fold cannot be replaced"));
    }
    Ok(())
}

fn decode_capture_skips(bytes: Vec<u8>) -> Result<Vec<GenerationCaptureSkip>, rusqlite::Error> {
    serde_json::from_slice(&bytes)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(10, Type::Blob, Box::new(error)))
}

fn decode_entry_references(bytes: Vec<u8>) -> Result<BTreeMap<String, u64>, rusqlite::Error> {
    serde_json::from_slice(&bytes)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(10, Type::Blob, Box::new(error)))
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
        statements: r#"
        -- Preserve pending archive markers for recovery by their existing
        -- callers. They are tagged separately from complete retryable plans.
        CREATE TABLE writer_fold_state_v46 (
            session_ref BLOB PRIMARY KEY,
            barrier_count INTEGER NOT NULL DEFAULT 0,
            tail_bytes INTEGER NOT NULL DEFAULT 0,
            last_fold_unix_ms INTEGER NOT NULL DEFAULT 0,
            cumulative_archive_index BLOB NOT NULL DEFAULT X'',
            pending_fold BLOB
        ) STRICT;
        INSERT INTO writer_fold_state_v46
            (session_ref,barrier_count,tail_bytes,last_fold_unix_ms,cumulative_archive_index,pending_fold)
            SELECT session_ref,barrier_count,tail_bytes,last_fold_unix_ms,cumulative_archive_index,
                CASE WHEN pending_claim_seq IS NOT NULL THEN
                    CAST(json_object('ArchiveOnly', json_object(
                        'claim_seq', pending_claim_seq,
                        'archive_index', hex(pending_archive_index))) AS BLOB)
                END
            FROM writer_fold_state;
        DROP TABLE writer_fold_state;
        ALTER TABLE writer_fold_state_v46 RENAME TO writer_fold_state;
        CREATE TABLE writer_fold_watermarks (
            session_ref BLOB PRIMARY KEY,
            covered_through INTEGER NOT NULL CHECK(covered_through >= 0),
            retention_floor INTEGER NOT NULL CHECK(retention_floor > 0),
            completed_token_seq INTEGER NOT NULL CHECK(completed_token_seq >= 0),
            completed_header_hash BLOB NOT NULL CHECK(length(completed_header_hash) = 32)
        ) STRICT;
        CREATE TABLE completed_tail_uploads (
            session_ref BLOB NOT NULL,
            object_id BLOB NOT NULL,
            binding BLOB NOT NULL,
            PRIMARY KEY(session_ref,object_id)
        ) STRICT;
        "#,
    },
];

#[derive(Debug, thiserror::Error)]
pub enum EngramStoreError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("db: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("invalid stored data: {0}")]
    InvalidData(String),
    #[error("pending legacy control appends: let the older binary finish recovery before upgrading across schema 36")]
    PendingLegacyControlAppends,
    #[error("GC inventory walk busy, held by {holder}")]
    GcPreviewWalkBusy { holder: String },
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
    /// Legacy sealed classification bytes retained for compatibility with
    /// older stores; the explicit columns below are the queryable contract.
    pub classification_blob: Option<Vec<u8>>,
    pub classification_term: Option<u64>,
    pub classification_token_hash: Option<[u8; 32]>,
    pub classification_cloud_durable: Option<bool>,
    pub pub_ok: LeasePubOk,
    pub last_token_hash: Option<[u8; 32]>,
    pub acquire_id: Option<[u8; 16]>,
    pub ack_through_seq: u64,
    /// Last signed server lease expiry while active; after a renewal send
    /// becomes uncertain, this is the durable deadline for abandoning authority.
    pub renewal_deadline_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRootRow {
    pub session_ref: [u8; 16],
    pub last_verified_token_hash: [u8; 32],
    pub token_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredRootRow {
    pub session_ref: [u8; 16],
    pub terminal_header_hash: [u8; 32],
    pub terminal_token_seq: u64,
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
            _ => Err(rusqlite::Error::InvalidQuery),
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

/// The columns `query_generation` selects, in select order: device_seq, pub_id,
/// commit_hash, manifest_object_id, key_epoch, chunk_policy, entry_count,
/// staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json, created_at,
/// published, generation_closure_objects, generation_closure_entries_json,
/// reused_objects, new_objects, new_bytes, generation_entry_new_json. Named so the absent-versus-error helper has one type to speak
/// about instead of repeating a nineteen-element tuple.
type GenerationTuple = (
    u64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    u32,
    ChunkPolicy,
    u64,
    u64,
    Option<u64>,
    Option<u64>,
    Option<Vec<GenerationCaptureSkip>>,
    u64,
    bool,
    Option<u64>,
    Option<BTreeMap<String, u64>>,
    Option<u64>,
    Option<u64>,
    Option<u64>,
    Option<BTreeMap<String, GenerationEntryNew>>,
);

/// The capture code path that emitted a skip persisted with the generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationCaptureSkipCause {
    ExcludedRootSymlink,
    ExcludedPathAbsent,
    NonRegularFilesystemEntry,
    UnrepresentableItemPath,
    UnimplementedMechanism,
}

impl GenerationCaptureSkipCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExcludedRootSymlink => "excluded_root_symlink",
            Self::ExcludedPathAbsent => "excluded_path_absent",
            Self::NonRegularFilesystemEntry => "non_regular_filesystem_entry",
            Self::UnrepresentableItemPath => "unrepresentable_item_path",
            Self::UnimplementedMechanism => "unimplemented_mechanism",
        }
    }
}

/// One omission attributed to a declared entry while capturing a generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationCaptureSkip {
    pub entry_id: String,
    pub cause: GenerationCaptureSkipCause,
    pub reason: String,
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
    pub landed_head: Option<PublicationHead>,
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
pub struct CaptureRefusalModule {
    pub module_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRefusalStatus {
    pub count: u64,
    pub last_refused_at: i64,
    pub generation_before_refusal: Option<u64>,
    pub last_successful_generation: Option<u64>,
    pub modules: Vec<CaptureRefusalModule>,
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

/// A sealed blob plus the envelope object id it was sealed under (the
/// id is the §4.2 key-derivation context, so both travel together).
pub type SealedBlob = ([u8; 16], Vec<u8>);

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

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingWriterFold {
    pub claim_seq: u64,
    #[serde(with = "archive_index_hex")]
    pub archive_index: Vec<u8>,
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

// Existing writers save only a claim sequence and archive index. The enum tag
// distinguishes that limited intent from a full set of retryable object bindings.
#[derive(serde::Serialize, serde::Deserialize)]
enum StoredWriterFold {
    ArchiveOnly(PendingWriterFold),
    Plan(WriterFoldPlan),
}

pub struct PublishedHistory {
    pub recent: Vec<GenerationRow>,
    pub sample_count: usize,
    pub intervals_valid: bool,
}

pub struct EngramStore {
    inner: SqliteStore,
}

/// A persisted dedup map read back from its chunk rows: the object id it was
/// sealed under, the chunk bodies in sequence order, and the plaintext digest
/// the writer recorded.
///
/// Named because the tuple is what a reader has to reason about -- three
/// values whose ORDER is the only thing distinguishing two `[u8; 16]`-shaped
/// mistakes from each other.
pub type StoredDedupMap = ([u8; 16], Vec<Vec<u8>>, [u8; 32]);

const LEASE_SELECT: &str = "SELECT session_ref, state, classification_blob, classification_term, classification_token_hash, classification_cloud_durable, last_token_hash, acquire_id, ack_through_seq, pub_ok, renewal_deadline_unix_ms FROM lease_state";

fn decode_lease_row(r: &rusqlite::Row<'_>) -> Result<LeaseRow, rusqlite::Error> {
    Ok(LeaseRow {
        session_ref: fixed_bytes::<16>(r.get(0)?, "lease session reference must be 16 bytes")?,
        state: LeaseState::parse(&r.get::<_, String>(1)?).ok_or(rusqlite::Error::InvalidQuery)?,
        classification_blob: r.get(2)?,
        classification_term: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
        classification_token_hash: r
            .get::<_, Option<Vec<u8>>>(4)?
            .map(|v| fixed_bytes::<32>(v, "classification hash must be 32 bytes"))
            .transpose()?,
        classification_cloud_durable: r.get::<_, Option<i64>>(5)?.map(|v| v != 0),
        last_token_hash: r
            .get::<_, Option<Vec<u8>>>(6)?
            .map(|v| fixed_bytes::<32>(v, "token hash must be 32 bytes"))
            .transpose()?,
        acquire_id: r
            .get::<_, Option<Vec<u8>>>(7)?
            .map(|v| fixed_bytes::<16>(v, "acquire id must be 16 bytes"))
            .transpose()?,
        ack_through_seq: r.get::<_, i64>(8)? as u64,
        pub_ok: LeasePubOk::parse(&r.get::<_, String>(9)?).ok_or(rusqlite::Error::InvalidQuery)?,
        renewal_deadline_unix_ms: r.get::<_, Option<i64>>(10)?.map(|v| v as u64),
    })
}

fn clear_publication_rows(
    conn: &rusqlite::Connection,
    device_seq: u64,
) -> Result<(), rusqlite::Error> {
    for table in ["publication_claim_batches", "publication_reservations"] {
        conn.execute(&format!("DELETE FROM {table} WHERE pub_id IN (SELECT pub_id FROM generations WHERE device_seq = ?1 UNION SELECT pub_id FROM publication_attempts WHERE generation_seq = ?1)"), params![device_seq as i64])?;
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
        params![device_seq as i64],
    )?;
    Ok(())
}

impl EngramStore {
    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, EngramStoreError> {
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
        let outcome = inner.migrate(NS, MIGRATIONS)?;
        // An older binary can open this store only if it knows every table and
        // column the store now uses. Migrations up to 36 renamed columns and
        // dropped tables, so no binary older than schema 36 can. Above that,
        // a newer schema still guarantees nothing: a later version may also
        // write serialized values an older binary cannot decode.
        if outcome.store_ahead() {
            eprintln!(
                "engram store: store_ahead -- schema {} recorded, binary chain max {} \
                 (store ahead; compatibility is not guaranteed, schema 36 rollback floor)",
                outcome.recorded, outcome.chain_max
            );
        }
        Ok(Self { inner })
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

    // ---- staging journal (§7) ------------------------------------------

    /// Upsert the sealed journal blob for a publication. Fenced write:
    /// a superseded writer (newer lease epoch in the DB) is rejected.
    pub fn put_staging_journal(
        &self,
        pub_id: [u8; 16],
        object_id: [u8; 16],
        journal_blob: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO staging_journal (pub_id, object_id, journal_blob, updated_at)
                 VALUES (?1, ?2, ?3, unixepoch())
                 ON CONFLICT(pub_id) DO UPDATE SET
                   object_id = excluded.object_id,
                   journal_blob = excluded.journal_blob,
                   updated_at = excluded.updated_at",
                params![pub_id, object_id, journal_blob],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The sealed journal + its envelope object id, if this publication
    /// reached STAGED.
    pub fn get_staging_journal(
        &self,
        pub_id: [u8; 16],
    ) -> Result<Option<SealedBlob>, EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT object_id, journal_blob FROM staging_journal WHERE pub_id = ?1",
                params![pub_id],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
        })?;
        row.map(|(oid, blob)| Ok((fixed_bytes::<16>(oid, "object id must be 16 bytes")?, blob)))
            .transpose()
    }

    pub fn delete_staging_journal(&self, pub_id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM staging_journal WHERE pub_id = ?1",
                params![pub_id],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- generations (§6 device chain, local ledger) --------------------

    /// Reserve the next signed generation identity and snapshot its parent in
    /// one writer-fenced transaction. Use the last reconciled cloud head, not an
    /// unpublished predecessor, so the signed parent is the same cloud head
    /// that publication expects to replace even during an outage.
    pub fn reserve_generation(&self) -> Result<GenerationReservation, EngramStoreError> {
        self.inner
            .with_conn_fenced(|conn| {
                let parent_commit_hash = conn
                    .query_row(
                        "SELECT commit_hash FROM (
                             SELECT device_seq, commit_hash FROM generations WHERE published = 1
                              UNION ALL
                             SELECT device_seq, commit_hash FROM generation_retirement_tombstones
                             WHERE landed_object_id IS NOT NULL
                         ) ORDER BY device_seq DESC LIMIT 1",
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
            .map_err(Into::into)
    }

    /// Insert a completed generation at the exact sequence reserved before its
    /// manifest was signed. Consuming the opaque reservation keeps signing and
    /// ledger persistence on one allocation path. Callers with no omissions use
    /// this measured-empty form; capture paths with omissions use
    /// `record_generation_with_skips` so the row and evidence commit together.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
    ) -> Result<u64, EngramStoreError> {
        self.record_generation_with_skips(
            reservation,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            &[],
        )
    }

    /// Insert a completed generation and the runtime skips measured by its walk.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_with_skips(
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
    ) -> Result<u64, EngramStoreError> {
        self.record_generation_full(
            reservation,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            capture_skips,
            None,
        )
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
        let generation_closure_objects =
            closure_accounting.map(|accounting| accounting.objects as i64);
        let reused_objects = closure_accounting.map(|accounting| accounting.reused_objects as i64);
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
            .map(|value| value as i64);
        let new_bytes = closure_accounting
            .and_then(|accounting| {
                accounting.new_bytes.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_bytes).sum::<u64>())
                })
            })
            .map(|value| value as i64);
        self.inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO generations
                   (device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                    entry_count, staged_bytes, published, created_at, capture_skips_json,
                     generation_closure_objects, generation_closure_entries_json, reused_objects,
                     new_objects, new_bytes, generation_entry_new_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, unixepoch(), ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        device_seq as i64,
                        pub_id,
                        commit_hash,
                        manifest_object_id,
                        key_epoch as i64,
                        chunk_policy.as_str(),
                        entry_count as i64,
                        staged_bytes as i64,
                        capture_skips_json,
                        generation_closure_objects,
                        closure_entries_json,
                        reused_objects,
                        new_objects,
                        new_bytes,
                        entry_new_json,
                    ],
                )?;
                Ok(device_seq)
            })
            .map_err(Into::into)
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

    /// Separates "the row is not there" from "the read failed".
    ///
    /// `query_row(..).ok()` collapses both into `None`, so a locked database, a
    /// schema mismatch, or an I/O error all answer with the same silence as an
    /// empty table. On the publish path that silence is reported as
    /// `nothing_to_publish` and the scheduler moves on, so a transient read
    /// failure would look exactly like a drained backlog and stop backups while
    /// every surface reported normal.
    fn absent_or_error(
        result: Result<GenerationTuple, rusqlite::Error>,
    ) -> Result<Option<GenerationTuple>, rusqlite::Error> {
        match result {
            Ok(row) => Ok(Some(row)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn query_generation(
        &self,
        seq: Option<u64>,
        unpublished_only: bool,
    ) -> Result<Option<GenerationRow>, EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            let map = |r: &rusqlite::Row<'_>| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)? as u32,
                    ChunkPolicy::parse(&r.get::<_, String>(5)?)?,
                    r.get::<_, i64>(6)? as u64,
                    r.get::<_, i64>(7)? as u64,
                    r.get::<_, Option<i64>>(8)?.map(|value| value as u64),
                    r.get::<_, Option<i64>>(9)?.map(|value| value as u64),
                    r.get::<_, Option<Vec<u8>>>(10)?
                        .map(decode_capture_skips)
                        .transpose()?,
                    r.get::<_, i64>(11)? as u64,
                    r.get::<_, i64>(12)? != 0,
                    r.get::<_, Option<i64>>(13)?.map(|value| value as u64),
                    r.get::<_, Option<Vec<u8>>>(14)?
                        .map(decode_entry_references)
                        .transpose()?,
                    r.get::<_, Option<i64>>(15)?.map(|value| value as u64),
                    r.get::<_, Option<i64>>(16)?.map(|value| value as u64),
                    r.get::<_, Option<i64>>(17)?.map(|value| value as u64),
                    r.get::<_, Option<Vec<u8>>>(18)?
                        .map(decode_generation_entry_new)
                        .transpose()?,
                ))
            };
            // Each arm yields a Result so a failed read stays distinguishable
            // from an empty one; `absent_or_error` collapses only the genuine
            // no-rows case to None.
            let row = match (seq, unpublished_only) {
                (Some(s), true) => conn
                    .query_row(
                        "SELECT device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                         entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json,
                         created_at, published, generation_closure_objects, generation_closure_entries_json,
                          reused_objects, new_objects, new_bytes, generation_entry_new_json
                         FROM generations WHERE device_seq = ?1 AND published = 0",
                        params![s as i64],
                        map,
                    ),
                (Some(s), false) => conn
                    .query_row(
                        "SELECT device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                         entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json,
                         created_at, published, generation_closure_objects, generation_closure_entries_json,
                          reused_objects, new_objects, new_bytes, generation_entry_new_json
                         FROM generations WHERE device_seq = ?1",
                        params![s as i64],
                        map,
                    ),
                (None, true) => conn
                    .query_row(
                        "SELECT device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                         entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json,
                         created_at, published, generation_closure_objects, generation_closure_entries_json,
                          reused_objects, new_objects, new_bytes, generation_entry_new_json
                         FROM generations WHERE published = 0 ORDER BY device_seq DESC LIMIT 1",
                        [],
                        map,
                    ),
                (None, false) => conn
                    .query_row(
                        "SELECT device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                         entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json,
                         created_at, published, generation_closure_objects, generation_closure_entries_json,
                          reused_objects, new_objects, new_bytes, generation_entry_new_json
                         FROM generations ORDER BY device_seq DESC LIMIT 1",
                        [],
                        map,
                    ),
            };
            Self::absent_or_error(row)
        })?;
        Ok(row
            .map(
                |(
                    seq,
                    pub_id,
                    hash,
                    moid,
                    key_epoch,
                    chunk_policy,
                    entry_count,
                    staged_bytes,
                    uploaded_bytes,
                    uploaded_objects,
                    capture_skips,
                    created_at,
                    published,
                    generation_closure_objects,
                    generation_closure_entries,
                    reused_objects,
                    new_objects,
                    new_bytes,
                    entry_new,
                )| {
                    let p = fixed_bytes::<16>(pub_id, "generation pub_id must be 16 bytes")?;
                    let h = fixed_bytes::<32>(hash, "generation hash must be 32 bytes")?;
                    let m = fixed_bytes::<16>(moid, "generation manifest id must be 16 bytes")?;
                    Ok::<_, rusqlite::Error>(GenerationRow {
                        device_seq: seq,
                        pub_id: p,
                        commit_hash: h,
                        manifest_object_id: m,
                        key_epoch,
                        chunk_policy,
                        entry_count,
                        staged_bytes,
                        uploaded_bytes,
                        uploaded_objects,
                        capture_skips,
                        generation_closure_objects,
                        generation_closure_entries,
                        reused_objects,
                        created_at,
                        published,
                        new_objects,
                        new_bytes,
                        entry_new,
                    })
                },
            )
            .transpose()?)
    }

    /// The newest published predecessor of `device_seq`, if one exists.
    pub fn published_generation_before(
        &self,
        device_seq: u64,
    ) -> Result<Option<GenerationRow>, EngramStoreError> {
        let seq = self.inner.with_conn(|conn| {
            Ok(conn
                .query_row(
                    "SELECT MAX(device_seq) FROM generations
                     WHERE published = 1 AND device_seq < ?1",
                    params![device_seq as i64],
                    |row| row.get::<_, Option<i64>>(0),
                )?
                .map(|value| value as u64))
        })?;
        match seq {
            Some(seq) => self.generation(Some(seq)),
            None => Ok(None),
        }
    }

    /// The newest locally reconciled cloud head before a new generation. A
    /// retired row becomes eligible only after an exact cloud readback records
    /// its complete head cell.
    pub fn publication_head_before(
        &self,
        device_seq: u64,
    ) -> Result<Option<PublicationHead>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT device_seq, object_id, commit_hash, key_epoch, encoding_id FROM (
                         SELECT device_seq, manifest_object_id AS object_id, commit_hash,
                                key_epoch, 1 AS encoding_id
                         FROM generations WHERE published = 1 AND device_seq < ?1
                         UNION ALL
                         SELECT device_seq, landed_object_id AS object_id, commit_hash,
                                landed_key_epoch AS key_epoch, landed_encoding_id AS encoding_id
                         FROM generation_retirement_tombstones
                         WHERE landed_object_id IS NOT NULL AND device_seq < ?1
                     ) ORDER BY device_seq DESC LIMIT 1",
                    params![i64::try_from(device_seq).unwrap_or(i64::MAX)],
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
                            key_epoch: row.get::<_, i64>(3)? as u32,
                            encoding_id: row.get::<_, i64>(4)? as u8,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn generation_stats(&self) -> Result<GenerationStats, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN published = 0 THEN 1 ELSE 0 END), 0),
                            MAX(CASE WHEN published = 1 THEN device_seq END),
                            MAX(CASE WHEN published = 1 THEN published_at END)
                     FROM generations",
                    [],
                    |row| {
                        Ok(GenerationStats {
                            staged: row.get::<_, i64>(0)? as u64,
                            staged_unpublished: row.get::<_, i64>(1)? as u64,
                            last_published: row.get::<_, Option<i64>>(2)?.map(|value| value as u64),
                            last_publish_unix: row
                                .get::<_, Option<i64>>(3)?
                                .map(|value| value as u64),
                        })
                    },
                )
            })
            .map_err(Into::into)
    }

    /// The latest generation row: (device_seq, commit_hash, published).
    pub fn latest_generation(&self) -> Result<Option<(u64, [u8; 32], bool)>, EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT device_seq, commit_hash, published FROM generations
                     ORDER BY device_seq DESC LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? != 0,
                    ))
                },
            )
            .optional()
        })?;
        row.map(|(seq, hash, published)| {
            Ok((
                seq,
                fixed_bytes::<32>(hash, "commit hash must be 32 bytes")?,
                published,
            ))
        })
        .transpose()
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
                .query_map(params![device_seq as i64], |r| r.get::<_, Vec<u8>>(0))?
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
        self.inner
            .with_conn_fenced(|conn| {
                let changed = conn.execute(
                    "UPDATE generations
                     SET published = 1, uploaded_bytes = ?2, uploaded_objects = ?3,
                         published_at = unixepoch()
                     WHERE device_seq = ?1 AND published = 0",
                    params![
                        device_seq as i64,
                        uploaded_bytes as i64,
                        uploaded_objects as i64
                    ],
                )?;
                if changed != 1 {
                    return Err(rusqlite::Error::QueryReturnedNoRows);
                }
                conn.execute(
                    "INSERT INTO journal_chain (id, next_seq, prev_object_id)
                     VALUES (1, ?1, ?2)
                     ON CONFLICT(id) DO UPDATE SET
                       next_seq = excluded.next_seq,
                       prev_object_id = excluded.prev_object_id",
                    params![next_journal_seq as i64, previous_journal_object_id],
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
            .map_err(Into::into)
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
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT device_seq, pub_id, commit_hash, retired_at, cause,
                            landed_object_id, landed_key_epoch, landed_encoding_id
                     FROM generation_retirement_tombstones WHERE commit_hash = ?1",
                    params![commit_hash],
                    |row| {
                        let device_seq = row.get::<_, i64>(0)? as u64;
                        let object_id = row.get::<_, Option<Vec<u8>>>(5)?;
                        let key_epoch = row.get::<_, Option<i64>>(6)?;
                        let encoding_id = row.get::<_, Option<i64>>(7)?;
                        let landed_head = match (object_id, key_epoch, encoding_id) {
                            (Some(object_id), Some(key_epoch), Some(encoding_id)) => {
                                Some(PublicationHead {
                                    device_seq,
                                    object_id: fixed_bytes::<16>(
                                        object_id,
                                        "retired landed object_id must be 16 bytes",
                                    )?,
                                    commit_hash: fixed_bytes::<32>(
                                        row.get::<_, Vec<u8>>(2)?,
                                        "retired generation commit_hash must be 32 bytes",
                                    )?,
                                    key_epoch: key_epoch as u32,
                                    encoding_id: encoding_id as u8,
                                })
                            }
                            (None, None, None) => None,
                            _ => return Err(rusqlite::Error::InvalidQuery),
                        };
                        Ok(GenerationRetirementTombstone {
                            device_seq,
                            pub_id: fixed_bytes::<16>(
                                row.get::<_, Vec<u8>>(1)?,
                                "retired generation pub_id must be 16 bytes",
                            )?,
                            commit_hash: fixed_bytes::<32>(
                                row.get::<_, Vec<u8>>(2)?,
                                "retired generation commit_hash must be 32 bytes",
                            )?,
                            retired_at: row.get::<_, i64>(3)? as u64,
                            cause: row.get(4)?,
                            landed_head,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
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
        self.inner.with_conn_fenced(|conn| {
            let reserved_through = conn.query_row(
                "SELECT reserved_through FROM generation_seq_watermark WHERE id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )?;
            if device_seq == 0 || device_seq > reserved_through as u64 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM generations WHERE device_seq = ?1)",
                params![device_seq as i64],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(rusqlite::Error::InvalidQuery);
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
                params![device_seq as i64, pub_id, commit_hash, cause],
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

    /// Record a capture attempt at the single terminal funnel. The compatibility
    /// entry point records no cost or scheduler environment, so callers that did
    /// not measure I/O cannot accidentally turn absence into zero.
    ///
    /// `caller` has no such shorthand: every attempt states who started it, so a
    /// caller-less recording cannot quietly land as a real caller.
    pub fn record_capture_attempt(
        &self,
        outcome_code: Option<&str>,
        detail: Option<&str>,
        caller: CaptureCaller,
    ) -> Result<(), EngramStoreError> {
        self.record_capture_attempt_with_cost(outcome_code, detail, None, None, caller)
    }

    /// Record one terminal capture outcome and its already-observed logical I/O.
    ///
    /// Failure totals and cadence are streak-scoped. Success clears them because
    /// a lifetime accumulator would be a deadline rather than a bound on repeated
    /// work. `attempt_environment` is written only for failures; it is the event
    /// witness the automatic scheduler uses to admit a recovery probe after the
    /// ceiling without falling back to timer-based retries forever.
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
        self.inner.with_conn_fenced(|conn| {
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

            let failed = outcome_code.is_some();
            let streak = if failed {
                previous_streak.max(0).saturating_add(1)
            } else {
                0
            };
            let streak_started_at = failed.then(|| {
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
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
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

    pub fn record_capture_refusal(
        &self,
        modules: &[(String, String)],
    ) -> Result<(), EngramStoreError> {
        if modules.is_empty() {
            return Err(EngramStoreError::InvalidData(
                "capture refusal must name at least one module".into(),
            ));
        }
        self.inner.with_conn_fenced(|conn| {
            let generation_before_refusal =
                conn.query_row("SELECT MAX(device_seq) FROM generations", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })?;
            conn.execute(
                "INSERT INTO capture_refusal_latch
                     (id, refusal_count, last_refused_at, generation_before_refusal)
                 VALUES (1, 1, unixepoch(), ?1)
                 ON CONFLICT(id) DO UPDATE SET
                     refusal_count = capture_refusal_latch.refusal_count + 1,
                     last_refused_at = excluded.last_refused_at,
                     generation_before_refusal = excluded.generation_before_refusal",
                params![generation_before_refusal],
            )?;
            conn.execute("DELETE FROM capture_refusal_modules", [])?;
            for (module_id, reason) in modules {
                conn.execute(
                    "INSERT INTO capture_refusal_modules(module_id, reason) VALUES (?1, ?2)",
                    params![module_id, reason],
                )?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// The durable refusal latch plus the newest completed generation. Keeping
    /// both positions in this result lets callers render resolved vs unresolved
    /// without consulting a separate status surface.
    pub fn capture_refusal_status(&self) -> Result<Option<CaptureRefusalStatus>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let latch = conn
                    .query_row(
                        "SELECT refusal_count, last_refused_at, generation_before_refusal
                         FROM capture_refusal_latch WHERE id = 1",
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
                let Some((count, last_refused_at, generation_before_refusal)) = latch else {
                    return Ok(None);
                };
                let last_successful_generation =
                    conn.query_row("SELECT MAX(device_seq) FROM generations", [], |row| {
                        row.get::<_, Option<i64>>(0)
                            .map(|value| value.map(|value| value as u64))
                    })?;
                let mut statement = conn.prepare(
                    "SELECT module_id, reason FROM capture_refusal_modules ORDER BY module_id",
                )?;
                let modules = statement
                    .query_map([], |row| {
                        Ok(CaptureRefusalModule {
                            module_id: row.get(0)?,
                            reason: row.get(1)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Some(CaptureRefusalStatus {
                    count,
                    last_refused_at,
                    generation_before_refusal,
                    last_successful_generation,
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

    /// The newest locally reconciled cloud head. Unlike
    /// `newest_published_generation`, this retains an observed-landed head after
    /// its generation row has been retired.
    pub fn newest_publication_head(&self) -> Result<Option<PublicationHead>, EngramStoreError> {
        self.publication_head_before(u64::MAX)
    }

    /// Mark a known-retired commit as this device's observed cloud head. The
    /// exact hash match is the ownership proof; all remaining staged plans were
    /// built against an older head and are retired in this same transaction.
    pub fn reconcile_observed_retired_head(
        &self,
        commit_hash: [u8; 32],
        object_id: [u8; 16],
        key_epoch: u32,
        encoding_id: u8,
    ) -> Result<Vec<(u64, [u8; 16])>, EngramStoreError> {
        self.inner
            .with_conn_fenced(|conn| {
                let retired_device_seq = conn.query_row(
                    "SELECT device_seq FROM generation_retirement_tombstones
                     WHERE commit_hash = ?1",
                    params![commit_hash],
                    |row| row.get::<_, i64>(0),
                )?;
                let later = {
                    let mut statement = conn.prepare(
                        "SELECT device_seq, pub_id, commit_hash FROM generations
                         WHERE published = 0 AND device_seq > ?1 ORDER BY device_seq",
                    )?;
                    let rows = statement
                        .query_map(params![retired_device_seq], |row| {
                            Ok((
                                row.get::<_, i64>(0)? as u64,
                                fixed_bytes::<16>(
                                    row.get::<_, Vec<u8>>(1)?,
                                    "generation pub_id must be 16 bytes",
                                )?,
                                fixed_bytes::<32>(
                                    row.get::<_, Vec<u8>>(2)?,
                                    "generation commit_hash must be 32 bytes",
                                )?,
                            ))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    rows
                };
                conn.execute(
                    "UPDATE generation_retirement_tombstones
                     SET landed_object_id = ?2, landed_key_epoch = ?3, landed_encoding_id = ?4
                     WHERE commit_hash = ?1",
                    params![commit_hash, object_id, key_epoch as i64, encoding_id as i64],
                )?;
                for (device_seq, pub_id, later_commit_hash) in &later {
                    clear_publication_rows(conn, *device_seq)?;
                    conn.execute(
                        "INSERT INTO generation_retirement_tombstones
                         (device_seq, pub_id, commit_hash, retired_at, cause)
                         VALUES (?1, ?2, ?3, unixepoch(), 'retired_head_reconciliation')",
                        params![*device_seq as i64, pub_id, later_commit_hash],
                    )?;
                    conn.execute(
                        "DELETE FROM staging_journal WHERE pub_id = ?1",
                        params![pub_id],
                    )?;
                    conn.execute(
                        "DELETE FROM restore_unit_runs WHERE generation = ?1 AND state = 'completed'",
                        params![*device_seq as i64],
                    )?;
                    let changed = conn.execute(
                        "DELETE FROM generations WHERE device_seq = ?1 AND published = 0",
                        params![*device_seq as i64],
                    )?;
                    if changed != 1 {
                        return Err(rusqlite::Error::QueryReturnedNoRows);
                    }
                }
                Ok(later
                    .into_iter()
                    .map(|(device_seq, pub_id, _)| (device_seq, pub_id))
                    .collect())
            })
            .map_err(Into::into)
    }

    /// Return the newest three decoded published generations for status, along
    /// with the total sample count and whether all published capture timestamps
    /// increase. Saturation classification needs only the newest two intervals,
    /// but an invalid older interval must still make the reported trend unknown.
    pub fn published_history(
        &self,
        recent_rows: usize,
    ) -> Result<PublishedHistory, EngramStoreError> {
        let limit = i64::try_from(recent_rows).unwrap_or(i64::MAX);
        let (seqs, sample_count, intervals_valid) = self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT device_seq FROM generations WHERE published = 1 ORDER BY device_seq DESC LIMIT ?1")?;
            let seqs = stmt.query_map(params![limit], |r| r.get::<_, i64>(0))?.collect::<Result<Vec<_>, _>>()?;
            let (count, invalid) = conn.query_row("SELECT sample_count, invalid_intervals != 0 FROM published_history_summary WHERE singleton = 1", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?))).optional()?.unwrap_or((0, false));
            Ok((seqs, count as usize, !invalid))
        })?;
        let recent = seqs
            .into_iter()
            .rev()
            .map(|seq| {
                self.generation(Some(seq as u64))?.ok_or_else(|| {
                    EngramStoreError::InvalidData("published history row disappeared".into())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PublishedHistory {
            recent,
            sample_count,
            intervals_valid,
        })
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

    /// Every published generation in ascending device_seq order. The
    /// retention migration uses this durable ledger as its local history
    /// source, then re-authenticates each manifest through the cloud.
    pub fn list_published_generations(&self) -> Result<Vec<GenerationRow>, EngramStoreError> {
        let rows = self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                          entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json,
                          created_at, published, generation_closure_objects, generation_closure_entries_json,
                          reused_objects, new_objects, new_bytes, generation_entry_new_json
                 FROM generations WHERE published = 1 ORDER BY device_seq ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i64>(4)? as u32,
                        ChunkPolicy::parse(&r.get::<_, String>(5)?)?,
                        r.get::<_, i64>(6)? as u64,
                        r.get::<_, i64>(7)? as u64,
                        r.get::<_, Option<i64>>(8)?.map(|value| value as u64),
                        r.get::<_, Option<i64>>(9)?.map(|value| value as u64),
                        r.get::<_, Option<Vec<u8>>>(10)?
                            .map(decode_capture_skips)
                            .transpose()?,
                        r.get::<_, i64>(11)? as u64,
                        r.get::<_, i64>(12)? != 0,
                        r.get::<_, Option<i64>>(13)?.map(|value| value as u64),
                        r.get::<_, Option<Vec<u8>>>(14)?
                            .map(decode_entry_references)
                            .transpose()?,
                        r.get::<_, Option<i64>>(15)?.map(|value| value as u64),
                        r.get::<_, Option<i64>>(16)?.map(|value| value as u64),
                        r.get::<_, Option<i64>>(17)?.map(|value| value as u64),
                        r.get::<_, Option<Vec<u8>>>(18)?
                            .map(decode_generation_entry_new)
                            .transpose()?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    seq,
                    pub_id,
                    hash,
                    manifest_id,
                    key_epoch,
                    chunk_policy,
                    entry_count,
                    staged_bytes,
                    uploaded_bytes,
                    uploaded_objects,
                    capture_skips,
                    created_at,
                    _published,
                    generation_closure_objects,
                    generation_closure_entries,
                    reused_objects,
                    new_objects,
                    new_bytes,
                    entry_new,
                )| {
                    let p = fixed_bytes::<16>(pub_id, "generation pub_id must be 16 bytes")?;
                    let h = fixed_bytes::<32>(hash, "generation hash must be 32 bytes")?;
                    let m =
                        fixed_bytes::<16>(manifest_id, "generation manifest id must be 16 bytes")?;
                    Ok::<_, rusqlite::Error>(GenerationRow {
                        device_seq: seq,
                        pub_id: p,
                        commit_hash: h,
                        manifest_object_id: m,
                        key_epoch,
                        chunk_policy,
                        entry_count,
                        staged_bytes,
                        uploaded_bytes,
                        uploaded_objects,
                        capture_skips,
                        generation_closure_objects,
                        generation_closure_entries,
                        reused_objects,
                        created_at,
                        published: true,
                        new_objects,
                        new_bytes,
                        entry_new,
                    })
                },
            )
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// Every staged-unpublished generation in ascending device_seq order.
    /// The post-publish and boot sweeps walk this list and re-evaluate each
    /// row's sealed-journal plan against the current published head.
    pub fn list_unpublished_generations(&self) -> Result<Vec<GenerationRow>, EngramStoreError> {
        let rows = self.inner.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                          entry_count, staged_bytes, uploaded_bytes, uploaded_objects, capture_skips_json,
                          created_at, published, generation_closure_objects, generation_closure_entries_json,
                          reused_objects, new_objects, new_bytes, generation_entry_new_json
                 FROM generations WHERE published = 0 ORDER BY device_seq ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i64>(4)? as u32,
                        ChunkPolicy::parse(&r.get::<_, String>(5)?)?,
                        r.get::<_, i64>(6)? as u64,
                        r.get::<_, i64>(7)? as u64,
                        r.get::<_, Option<i64>>(8)?.map(|value| value as u64),
                        r.get::<_, Option<i64>>(9)?.map(|value| value as u64),
                        r.get::<_, Option<Vec<u8>>>(10)?
                            .map(decode_capture_skips)
                            .transpose()?,
                        r.get::<_, i64>(11)? as u64,
                        r.get::<_, i64>(12)? != 0,
                        r.get::<_, Option<i64>>(13)?.map(|value| value as u64),
                        r.get::<_, Option<Vec<u8>>>(14)?
                            .map(decode_entry_references)
                            .transpose()?,
                        r.get::<_, Option<i64>>(15)?.map(|value| value as u64),
                        r.get::<_, Option<i64>>(16)?.map(|value| value as u64),
                        r.get::<_, Option<i64>>(17)?.map(|value| value as u64),
                        r.get::<_, Option<Vec<u8>>>(18)?
                            .map(decode_generation_entry_new)
                            .transpose()?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    seq,
                    pub_id,
                    hash,
                    moid,
                    key_epoch,
                    chunk_policy,
                    entry_count,
                    staged_bytes,
                    uploaded_bytes,
                    uploaded_objects,
                    capture_skips,
                    created_at,
                    _published,
                    generation_closure_objects,
                    generation_closure_entries,
                    reused_objects,
                    new_objects,
                    new_bytes,
                    entry_new,
                )| {
                    let p = fixed_bytes::<16>(pub_id, "generation pub_id must be 16 bytes")?;
                    let h = fixed_bytes::<32>(hash, "generation hash must be 32 bytes")?;
                    let m = fixed_bytes::<16>(moid, "generation manifest id must be 16 bytes")?;
                    Ok::<_, rusqlite::Error>(GenerationRow {
                        device_seq: seq,
                        pub_id: p,
                        commit_hash: h,
                        manifest_object_id: m,
                        key_epoch,
                        chunk_policy,
                        entry_count,
                        staged_bytes,
                        uploaded_bytes,
                        uploaded_objects,
                        capture_skips,
                        generation_closure_objects,
                        generation_closure_entries,
                        reused_objects,
                        created_at,
                        published: false,
                        new_objects,
                        new_bytes,
                        entry_new,
                    })
                },
            )
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// Retire a staged-unpublished generation: DELETE the generations row
    /// plus every store-level dependent keyed to it. Dependents cleaned:
    ///
    /// - `staging_journal` rows keyed by `pub_id` (the sealed resume journal);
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
        self.inner.with_conn_fenced(|conn| {
            let generation = conn
                .query_row(
                    "SELECT pub_id, commit_hash, published FROM generations WHERE device_seq = ?1",
                    params![device_seq as i64],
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
                return Err(rusqlite::Error::InvalidQuery);
            }
            clear_publication_rows(conn, device_seq)?;
            // The tombstone and DELETE share this fenced transaction. Any error
            // after the insert rolls both back rather than leaving an identity
            // gap that a cloud readback could misclassify as foreign.
            conn.execute(
                "INSERT INTO generation_retirement_tombstones
                 (device_seq, pub_id, commit_hash, retired_at, cause)
                 VALUES (?1, ?2, ?3, unixepoch(), ?4)",
                params![device_seq as i64, pub_id, commit_hash, cause],
            )?;
            conn.execute(
                "DELETE FROM staging_journal WHERE pub_id = ?1",
                params![pub_id],
            )?;
            conn.execute(
                "DELETE FROM restore_unit_runs WHERE generation = ?1 AND state = 'completed'",
                params![device_seq as i64],
            )?;
            let changed = conn.execute(
                "DELETE FROM generations WHERE device_seq = ?1",
                params![device_seq as i64],
            )?;
            if changed != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Ok(())
        })?;
        Ok(())
    }

    // ---- dedup map (§5.3) ----------------------------------------------

    pub fn put_dedup_map(
        &self,
        object_id: [u8; 16],
        map_blob: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO dedup_map (id, object_id, map_blob, updated_at)
                 VALUES (1, ?1, ?2, unixepoch())
                 ON CONFLICT(id) DO UPDATE SET
                   object_id = excluded.object_id,
                   map_blob = excluded.map_blob,
                   updated_at = excluded.updated_at",
                params![object_id, map_blob],
            )?;
            Ok(())
        })?;
        Ok(())
    }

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
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM dedup_map_chunks", [])?;
            for (seq, chunk) in chunks.iter().enumerate() {
                conn.execute(
                    "INSERT INTO dedup_map_chunks (seq, chunk_blob) VALUES (?1, ?2)",
                    params![seq as i64, chunk],
                )?;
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

    pub fn get_dedup_map(&self) -> Result<Option<SealedBlob>, EngramStoreError> {
        let row = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT object_id, map_blob FROM dedup_map WHERE id = 1",
                [],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
        })?;
        row.map(|(oid, blob)| Ok((fixed_bytes::<16>(oid, "object id must be 16 bytes")?, blob)))
            .transpose()
    }

    /// DELETE the single dedup_map row. The map is a CACHE (§5.3: rebuildable
    /// by walking the published manifest DAG), so dropping it costs duplicate
    /// uploads, never correctness. Used by the pin-refusal self-heal path: a
    /// reserve rejection with "pin refused" means the map points digests at
    /// object_ids the cloud does not hold, so the whole map is suspect and the
    /// module refuses to publish again until a fresh capture rebuilds it.
    pub fn clear_dedup_map(&self) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM dedup_map WHERE id = 1", [])?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- restore journal (§9) -------------------------------------------

    /// Record an entry's restore state. States only advance through the
    /// §9 machine; the caller owns ordering, the table owns durability.
    pub fn put_restore_state(&self, row: &RestoreRow) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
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
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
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
                Ok(rows)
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM restore_journal WHERE restore_id = ?1",
                params![restore_id],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // ---- cross-module unit restore ---------------------------------------

    /// Insert the run and its command id before the first owner network call.
    pub fn create_restore_unit_run(&self, row: &RestoreUnitRow) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO restore_unit_runs
                 (run_id, kind, unit_id, generation, command_id,
                  participant_plan_digest, state, owner_outcomes_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    row.run_id,
                    row.kind,
                    row.unit_id,
                    row.generation as i64,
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
                            let command: [u8; 16] = row
                                .get::<_, Vec<u8>>(3)?
                                .try_into()
                                .map_err(|_| rusqlite::Error::InvalidQuery)?;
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

    /// Find the newest nonterminal run for a unit. A caller retrying after a
    /// process crash does not have a response from which to recover run_id;
    /// completed runs are deliberately excluded so a fresh invocation still
    /// mints a new command id.
    pub fn pending_restore_unit_run(
        &self,
        kind: &str,
        unit_id: &str,
        generation: u64,
    ) -> Result<Option<RestoreUnitRow>, EngramStoreError> {
        self.pending_restore_unit_run_for_plan(kind, unit_id, generation, None)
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
                    params![kind, unit_id, generation as i64, plan_digest],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            value
                .map(|bytes| bytes.try_into().map_err(|_| rusqlite::Error::InvalidQuery))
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
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO lease_state
                   (session_ref, state, classification_blob, classification_term,
                    classification_token_hash, classification_cloud_durable,
                    last_token_hash, acquire_id, ack_through_seq, pub_ok,
                    renewal_deadline_unix_ms, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, unixepoch())
                 ON CONFLICT(session_ref) DO UPDATE SET
                   state = excluded.state,
                   classification_blob = excluded.classification_blob,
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
                    row.classification_blob,
                    row.classification_term.map(|v| v as i64),
                    row.classification_token_hash,
                    row.classification_cloud_durable.map(i64::from),
                    row.last_token_hash,
                    row.acquire_id,
                    row.ack_through_seq as i64,
                    row.pub_ok.as_str(),
                    row.renewal_deadline_unix_ms.map(|value| value as i64)
                ],
            )?;
            Ok(())
        })?;
        Ok(())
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
        Ok(value.map(|value| match value.as_str() {
            "expired" => LeaseLossCause::Expired,
            "foreign_holder" => LeaseLossCause::ForeignHolder,
            _ => unreachable!("loss cause constrained by schema"),
        }))
    }

    pub fn put_lease_loss_cause(
        &self,
        session_ref: [u8; 16],
        cause: Option<LeaseLossCause>,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_watermarks(session_ref,durable_watermark,updated_at) VALUES(?1,?2,unixepoch())
                 ON CONFLICT(session_ref) DO UPDATE SET durable_watermark=MAX(durable_watermark,excluded.durable_watermark),updated_at=excluded.updated_at",
                params![session_ref, watermark as i64],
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

    pub fn put_retired_root(&self, row: &RetiredRootRow) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            if let Ok((hash, seq)) = conn.query_row(
                "SELECT terminal_token_hash, terminal_token_seq FROM retired_roots WHERE session_ref = ?1",
                params![row.session_ref],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
            ) {
                if hash != row.terminal_header_hash || seq as u64 != row.terminal_token_seq {
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                        std::io::Error::other("retired root is immutable"),
                    )));
                }
                return Ok(());
            }
            conn.execute(
                "INSERT INTO retired_roots(session_ref,terminal_token_hash,terminal_token_seq) VALUES(?1,?2,?3)
                 ON CONFLICT(session_ref) DO NOTHING",
                params![row.session_ref, row.terminal_header_hash, row.terminal_token_seq as i64],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn retired_roots(&self) -> Result<Vec<RetiredRootRow>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut statement = conn.prepare("SELECT session_ref,terminal_token_hash,terminal_token_seq FROM retired_roots ORDER BY session_ref")?;
            let rows = statement.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?)))?.collect::<Result<Vec<_>, _>>()?;
            rows.into_iter().map(|(session, hash, seq)| {
                Ok(RetiredRootRow { session_ref: session.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?, terminal_header_hash: hash.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?, terminal_token_seq: seq as u64 })
            }).collect::<Result<Vec<_>, rusqlite::Error>>()
        }).map_err(Into::into)
    }

    pub fn put_classification(
        &self,
        session_ref: [u8; 16],
        term: u64,
        base_token_hash: [u8; 32],
        cloud_durable: bool,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE lease_state SET classification_term = ?2, classification_token_hash = ?3, classification_cloud_durable = ?4, updated_at = unixepoch() WHERE session_ref = ?1", params![session_ref, term as i64, base_token_hash, i64::from(cloud_durable)])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_classification_axis(
        &self,
        session_ref: [u8; 16],
        term: u64,
        base_token_hash: [u8; 32],
        pub_ok: LeasePubOk,
        cloud_durable: bool,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE lease_state SET classification_term = ?2, classification_token_hash = ?3, classification_cloud_durable = ?4, pub_ok = ?5, updated_at = unixepoch() WHERE session_ref = ?1", params![session_ref, term as i64, base_token_hash, i64::from(cloud_durable), pub_ok.as_str()])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_session_root(&self, row: &SessionRootRow) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            let current = conn.query_row("SELECT last_verified_token_hash, token_seq FROM session_roots WHERE session_ref = ?1", params![row.session_ref], |r| Ok((fixed_bytes::<32>(r.get::<_, Vec<u8>>(0)?, "session root hash must be 32 bytes")?, r.get::<_, i64>(1)?))).optional()?;
            if let Some((hash, seq)) = current {
                if row.token_seq < seq as u64 || (row.token_seq == seq as u64 && hash != row.last_verified_token_hash) {
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other("session root regression"))));
                }
            }
            conn.execute("INSERT INTO session_roots(session_ref,last_verified_token_hash,token_seq) VALUES(?1,?2,?3) ON CONFLICT(session_ref) DO UPDATE SET last_verified_token_hash=excluded.last_verified_token_hash, token_seq=excluded.token_seq", params![row.session_ref, row.last_verified_token_hash, row.token_seq as i64])?;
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute("INSERT OR IGNORE INTO fork_nonces(session_ref,base_token_hash,nonce) VALUES(?1,?2,randomblob(16))", params![session_ref, base_token_hash])?;
            let nonce: Vec<u8> = conn.query_row("SELECT nonce FROM fork_nonces WHERE session_ref = ?1 AND base_token_hash = ?2", params![session_ref, base_token_hash], |r| r.get(0))?;
            nonce.try_into().map_err(|_| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other("invalid fork nonce"))))
        }).map_err(Into::into)
    }

    pub fn ack_through_seq(&self, session_ref: [u8; 16], ack: u64) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE lease_state SET ack_through_seq = MAX(ack_through_seq, ?2), updated_at = unixepoch() WHERE session_ref = ?1", params![session_ref, ack as i64])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_writer_claim_seq(
        &self,
        session_ref: [u8; 16],
        claim_seq: u64,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_claim_watermarks(session_ref,claim_seq) VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET claim_seq=MAX(claim_seq,excluded.claim_seq)",
                params![session_ref, claim_seq as i64],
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
    pub fn append_session_wal(
        &self,
        session_ref: [u8; 16],
        bytes: &[u8],
    ) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn_fenced(|conn| {
                let previous = conn.query_row(
                    "SELECT MAX(
                         COALESCE((SELECT MAX(seq) FROM session_wal_records WHERE session_ref=?1),0),
                         COALESCE((SELECT uploaded_through FROM writer_upload_watermarks
                                   WHERE session_ref=?1),0)
                     )",
                    params![session_ref],
                    |row| row.get::<_, i64>(0),
                )? as u64;
                let seq = previous.checked_add(1).ok_or_else(|| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                        "session WAL sequence exhausted",
                    )))
                })?;
                conn.execute(
                    "INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)",
                    params![session_ref, seq as i64, bytes],
                )?;
                Ok(seq)
            })
            .map_err(Into::into)
    }

    /// Atomically compare a producer's byte cursor, append one framed record,
    /// and advance its stream end. The callback frames the assigned offset;
    /// pruning uploaded WAL payloads never changes these durable stream ends.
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
        self.inner.with_conn_fenced(|conn| {
            let offset = conn.query_row("SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2", params![session_ref, stream], |row| row.get::<_, i64>(0)).optional()?.unwrap_or(0) as u64;
            if from_offset.is_some_and(|from| from != offset) { return Ok(SessionRecordAppend::OffsetMismatch { expected_offset: offset }); }
            let end_offset = offset.checked_add(payload_len).and_then(|end| i64::try_from(end).ok()).ok_or_else(|| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other("session stream offset overflow"))))?;
            let bytes = frame(offset).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(error))))?;
            let previous = conn.query_row("SELECT MAX(COALESCE((SELECT MAX(seq) FROM session_wal_records WHERE session_ref=?1),0),COALESCE((SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1),0))", params![session_ref], |row| row.get::<_, i64>(0))?;
            let seq = previous.checked_add(1).ok_or_else(|| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other("session sequence overflow"))))?;
            conn.execute("INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)", params![session_ref, seq, bytes])?;
            conn.execute("INSERT INTO session_stream_offsets(session_ref,stream,end_offset) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET end_offset=excluded.end_offset", params![session_ref, stream, end_offset])?;
            Ok(SessionRecordAppend::Appended { seq: seq as u64, offset, end_offset: end_offset as u64 })
        }).map_err(Into::into)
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

    /// Merge verified cloud stream ends during takeover; local admission can
    /// already extend that prefix, so importing it must never rewind a cursor.
    pub fn import_session_stream_offsets(
        &self,
        session_ref: [u8; 16],
        offsets: &std::collections::BTreeMap<String, u64>,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            for (stream, offset) in offsets {
                let end = i64::try_from(*offset).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                conn.execute("INSERT INTO session_stream_offsets(session_ref,stream,end_offset) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET end_offset=MAX(end_offset,excluded.end_offset)", params![session_ref, stream, end])?;
            }
            Ok(())
        }).map_err(Into::into)
    }

    pub fn session_wal_watermark(&self, session_ref: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COALESCE(MAX(seq),0) FROM session_wal_records WHERE session_ref=?1",
                    params![session_ref],
                    |row| row.get::<_, i64>(0),
                )
                .map(|value| value as u64)
            })
            .map_err(Into::into)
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
                        params![session_ref, from_seq as i64, through_seq as i64],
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

    pub fn put_writer_uploaded_through(
        &self,
        session_ref: [u8; 16],
        uploaded_through: u64,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET uploaded_through=MAX(uploaded_through,excluded.uploaded_through)",
                params![session_ref, uploaded_through as i64],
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_fold_state(session_ref,barrier_count,tail_bytes,last_fold_unix_ms)
                 VALUES(?1,?2,?3,?4)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   barrier_count=excluded.barrier_count,
                   tail_bytes=excluded.tail_bytes,
                   last_fold_unix_ms=excluded.last_fold_unix_ms",
                params![
                    state.session_ref,
                    state.barrier_count as i64,
                    state.tail_bytes as i64,
                    state.last_fold_unix_ms as i64,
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

    pub fn publication_attempt(
        &self,
        generation_seq: u64,
    ) -> Result<Option<PublicationAttemptRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                    params![generation_seq as i64],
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

    pub fn put_publication_attempt(
        &self,
        attempt: &PublicationAttemptRow,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_attempts(generation_seq,pub_id,attempt) VALUES(?1,?2,?3)",
                params![
                    attempt.generation_seq as i64,
                    attempt.pub_id,
                    i64::from(attempt.attempt),
                ],
            )?;
            let stored = conn.query_row(
                "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                params![attempt.generation_seq as i64],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )?;
            if stored != (attempt.pub_id.to_vec(), i64::from(attempt.attempt)) {
                return Err(rusqlite::Error::InvalidQuery);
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
        self.inner
            .with_conn_fenced(|conn| {
                let changed = conn.execute(
                    "UPDATE publication_attempts
                 SET pub_id=?1,attempt=attempt+1
                 WHERE generation_seq=?2 AND pub_id=?3",
                    params![next_pub_id, generation_seq as i64, expected_pub_id],
                )?;
                let stored = conn.query_row(
                    "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                    params![generation_seq as i64],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
                )?;
                if changed == 0 && stored.0 != next_pub_id.to_vec() {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                conn.execute(
                    "DELETE FROM publication_claim_batches WHERE pub_id=?1",
                    params![expected_pub_id],
                )?;
                conn.execute(
                    "DELETE FROM publication_reservations WHERE pub_id=?1",
                    params![expected_pub_id],
                )?;
                Ok(PublicationAttemptRow {
                    generation_seq,
                    pub_id: fixed_bytes(stored.0, "publication attempt id")?,
                    attempt: u32::try_from(stored.1)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, stored.1))?,
                })
            })
            .map_err(Into::into)
    }

    pub fn clear_publication_attempt(&self, generation_seq: u64) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM publication_attempts WHERE generation_seq=?1",
                params![generation_seq as i64],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_publication_replan_exclusions(
        &self,
        object_ids: &[[u8; 16]],
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            for object_id in object_ids {
                conn.execute(
                    "INSERT OR IGNORE INTO publication_replan_exclusions(object_id) VALUES(?1)",
                    params![object_id],
                )?;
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

    pub fn clear_publication_replan_exclusions(&self) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM publication_replan_exclusions", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_publication_reservation(
        &self,
        reservation: &PublicationReservationRow,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_reservations(pub_id,bytes,expires_at) VALUES(?1,?2,?3)",
                params![
                    reservation.pub_id,
                    reservation.bytes as i64,
                    reservation.expires_at as i64,
                ],
            )?;
            let stored = conn.query_row(
                "SELECT bytes,expires_at FROM publication_reservations WHERE pub_id=?1",
                params![reservation.pub_id],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )?;
            if stored != (reservation.bytes, reservation.expires_at) {
                return Err(rusqlite::Error::InvalidQuery);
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO publication_claim_batches(pub_id,batch_seq,claims_json,reply_json) VALUES(?1,?2,?3,?4)",
                params![
                    batch.pub_id,
                    batch.batch_seq as i64,
                    batch.claims_json,
                    batch.reply_json,
                ],
            )?;
            let stored = conn.query_row(
                "SELECT claims_json,reply_json FROM publication_claim_batches WHERE pub_id=?1 AND batch_seq=?2",
                params![batch.pub_id, batch.batch_seq as i64],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )?;
            if stored.0 != batch.claims_json || stored.1 != batch.reply_json {
                return Err(rusqlite::Error::InvalidQuery);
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
        let changed = self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE publication_claim_batches SET uploaded_at=COALESCE(uploaded_at,?3)
                 WHERE pub_id=?1 AND batch_seq=?2",
                params![pub_id, batch_seq as i64, uploaded_at as i64],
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

    pub fn clear_publication_claim_batches(
        &self,
        pub_id: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM publication_claim_batches WHERE pub_id=?1",
                params![pub_id],
            )?;
            conn.execute(
                "DELETE FROM publication_reservations WHERE pub_id=?1",
                params![pub_id],
            )?;
            Ok(())
        })?;
        Ok(())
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
        self.inner.with_conn_fenced(|conn| {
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
                params![session_ref, token_object_id, token_seq as i64, roots_wire],
            )?;
            Ok(())
        })?;
        let observed = self.session_protected_union(session_ref)?;
        if observed.as_ref().is_none_or(|row| {
            row.token_object_id != token_object_id
                || row.token_seq != token_seq
                || row.roots != roots
        }) {
            return Err(EngramStoreError::Db(rusqlite::Error::InvalidQuery));
        }
        Ok(())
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
                return Err(EngramStoreError::Db(rusqlite::Error::InvalidQuery));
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
                token_seq: u64::try_from(token_seq)
                    .map_err(|_| EngramStoreError::Db(rusqlite::Error::InvalidQuery))?,
                roots,
            })
        })
        .transpose()
    }

    pub fn put_pending_tail_claim(
        &self,
        claim: &PendingTailClaimRow,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO pending_tail_claims(session_ref,claim_seq,first_seq,last_seq,object_id,wire_len,wire_b3,account_generation,key_epoch)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   claim_seq=excluded.claim_seq,first_seq=excluded.first_seq,last_seq=excluded.last_seq,
                   object_id=excluded.object_id,wire_len=excluded.wire_len,wire_b3=excluded.wire_b3,
                   account_generation=excluded.account_generation,key_epoch=excluded.key_epoch",
                params![
                    claim.session_ref,
                    claim.claim_seq as i64,
                    claim.first_seq as i64,
                    claim.last_seq as i64,
                    claim.object_id,
                    claim.wire_len as i64,
                    claim.wire_b3,
                    claim.account_generation as i64,
                    claim.key_epoch as i64,
                ],
            )?;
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM pending_tail_claims WHERE session_ref=?1",
                params![session_ref],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The full archive references are local-only state because the session
    /// status endpoint intentionally exposes archive ids without digests.
    pub fn put_writer_cumulative_archive_index(
        &self,
        session_ref: [u8; 16],
        archive_index: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO writer_fold_state(session_ref,cumulative_archive_index)
                 VALUES(?1,?2)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   cumulative_archive_index=excluded.cumulative_archive_index",
                params![session_ref, archive_index],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn writer_cumulative_archive_index(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT cumulative_archive_index FROM writer_fold_state WHERE session_ref=?1",
                    params![session_ref],
                    |row| row.get(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    // Kept only until the module's incremental fold engine replaces its callers; deleted with them.
    pub fn put_pending_writer_fold(
        &self,
        session_ref: [u8; 16],
        claim_seq: u64,
        archive_index: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.store_pending_fold(
            session_ref,
            &StoredWriterFold::ArchiveOnly(PendingWriterFold {
                claim_seq,
                archive_index: archive_index.to_vec(),
            }),
        )
    }

    // Kept only until the module's incremental fold engine replaces its callers; deleted with them.
    pub fn pending_writer_fold(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<PendingWriterFold>, EngramStoreError> {
        match self.load_pending_fold(session_ref)? {
            Some(StoredWriterFold::ArchiveOnly(fold)) => Ok(Some(fold)),
            None => Ok(None),
            Some(StoredWriterFold::Plan(_)) => Err(EngramStoreError::InvalidData(
                "reproducible fold requires plan recovery".into(),
            )),
        }
    }

    // Kept only until the module's incremental fold engine replaces its callers; deleted with them.
    pub fn commit_pending_writer_fold(
        &self,
        session_ref: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        let fold = self
            .pending_writer_fold(session_ref)?
            .ok_or_else(|| EngramStoreError::InvalidData("no pending archive fold".into()))?;
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE writer_fold_state SET cumulative_archive_index=?2,pending_fold=NULL WHERE session_ref=?1",
                params![session_ref, fold.archive_index],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    // Kept only until the module's incremental fold engine replaces its callers; deleted with them.
    pub fn clear_pending_writer_fold(&self, session_ref: [u8; 16]) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE writer_fold_state SET pending_fold=NULL WHERE session_ref=?1",
                params![session_ref],
            )?;
            Ok(())
        })?;
        Ok(())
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

    fn store_pending_fold(
        &self,
        session_ref: [u8; 16],
        fold: &StoredWriterFold,
    ) -> Result<(), EngramStoreError> {
        let bytes =
            serde_json::to_vec(fold).map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.inner
            .with_conn_fenced(|conn| put_fold_bytes(conn, session_ref, &bytes))?;
        Ok(())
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
        self.inner.with_conn_fenced(|conn| {
            put_fold_bytes(conn, session_ref, &bytes)?;
            for (seq, record) in fallback_records {
                if *seq == 0 || *seq > plan.last_seq {
                    return Err(invalid_fold_data("fallback sequence outside plan"));
                }
                let changed = conn.execute(
                    "INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)
                     ON CONFLICT(session_ref,seq) DO UPDATE SET bytes=excluded.bytes
                     WHERE bytes=excluded.bytes",
                    params![session_ref, *seq as i64, record],
                )?;
                if changed != 1 {
                    return Err(invalid_fold_data("fallback WAL bytes conflict"));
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
            Some(StoredWriterFold::ArchiveOnly(_)) => Err(EngramStoreError::InvalidData(
                "archive-only fold is not a reproducible plan".into(),
            )),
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
        self.inner.with_conn_fenced(|conn| {
            let bytes: Option<Vec<u8>> = conn.query_row("SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1", params![session_ref], |row| row.get(0)).optional()?.flatten();
            let Some(bytes) = bytes else {
                let completed: Option<Vec<u8>> = conn.query_row("SELECT completed_header_hash FROM writer_fold_watermarks WHERE session_ref=?1", params![session_ref], |row| row.get(0)).optional()?;
                return if completed.as_deref() == Some(token_header_hash.as_slice()) { Ok(()) } else { Err(invalid_fold_data("no matching fold plan")) };
            };
            let stored: StoredWriterFold = serde_json::from_slice(&bytes).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e)))?;
            let StoredWriterFold::Plan(plan) = stored else { return Err(invalid_fold_data("not a reproducible fold plan")); };
            if plan.token_header_hash != token_header_hash { return Err(invalid_fold_data("fold header hash mismatch")); }
            let changed = conn.execute(
                "INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(session_ref) DO UPDATE SET covered_through=excluded.covered_through,retention_floor=excluded.retention_floor,completed_token_seq=excluded.completed_token_seq,completed_header_hash=excluded.completed_header_hash
                 WHERE excluded.covered_through >= covered_through AND excluded.retention_floor >= retention_floor AND excluded.completed_token_seq > completed_token_seq",
                params![session_ref, plan.last_seq as i64, plan.retention_floor as i64, plan.token_seq as i64, token_header_hash],
            )?;
            if changed != 1 { return Err(invalid_fold_data("fold watermarks would regress")); }
            conn.execute("INSERT INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET uploaded_through=MAX(uploaded_through,excluded.uploaded_through)", params![session_ref, plan.last_seq as i64])?;
            conn.execute("DELETE FROM session_wal_records WHERE session_ref=?1 AND seq < ?2", params![session_ref, plan.retention_floor as i64])?;
            conn.execute("UPDATE writer_fold_state SET pending_fold=NULL,barrier_count=0,tail_bytes=0 WHERE session_ref=?1", params![session_ref])?;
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
        self.inner.with_conn_fenced(|conn| {
            let bytes: Vec<u8> = conn.query_row(
                "SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1",
                params![session_ref],
                |row| row.get(0),
            )?;
            let stored: StoredWriterFold = serde_json::from_slice(&bytes).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(0, Type::Blob, Box::new(e))
            })?;
            let StoredWriterFold::Plan(plan) = stored else {
                return Err(invalid_fold_data("not a reproducible fold plan"));
            };
            if plan.token_header_hash != token_header_hash {
                return Err(invalid_fold_data("fold header hash mismatch"));
            }
            conn.execute(
                "UPDATE writer_fold_state SET pending_fold=NULL WHERE session_ref=?1",
                params![session_ref],
            )?;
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
        let bytes =
            serde_json::to_vec(tail).map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.inner.with_conn_fenced(|conn| {
            let existing: Option<Vec<u8>> = conn.query_row("SELECT binding FROM completed_tail_uploads WHERE session_ref=?1 AND object_id=?2", params![tail.claim.session_ref, tail.claim.object_id], |row| row.get(0)).optional()?;
            if let Some(existing) = existing {
                return if existing == bytes { Ok(()) } else { Err(invalid_fold_data("completed tail binding conflict")) };
            }
            let claim = &tail.claim;
            let changed = conn.execute(
                "DELETE FROM pending_tail_claims WHERE session_ref=?1 AND claim_seq=?2 AND first_seq=?3 AND last_seq=?4 AND object_id=?5 AND wire_len=?6 AND wire_b3=?7 AND account_generation=?8 AND key_epoch=?9",
                params![claim.session_ref, claim.claim_seq as i64, claim.first_seq as i64, claim.last_seq as i64, claim.object_id, claim.wire_len as i64, claim.wire_b3, claim.account_generation as i64, claim.key_epoch as i64],
            )?;
            if changed != 1 { return Err(invalid_fold_data("completed tail has no matching pending claim")); }
            conn.execute("INSERT INTO completed_tail_uploads(session_ref,object_id,binding) VALUES(?1,?2,?3)", params![claim.session_ref, claim.object_id, bytes])?;
            Ok(())
        })?;
        Ok(())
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
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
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
            if active >= 4 {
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

    /// Persist intent and consume the challenge in one fenced transaction.
    /// If a retry races the original request, only an identical intent is
    /// accepted; a different record or transcript cannot take its place.
    pub fn put_enrollment_intent(&self, row: &EnrollmentIntentRow) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            let existing: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT record_wire FROM enrollment_intents WHERE challenge_id=?1",
                    params![row.challenge_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(record_wire) = existing {
                if record_wire != row.record_wire {
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                        std::io::Error::other(
                            "enrollment intent does not match the existing ceremony",
                        ),
                    )));
                }
                return Ok(());
            }
            conn.execute(
                "INSERT INTO enrollment_intents(
                    challenge_id,account_id,request_digest,request_blob,challenge_blob,
                    responder_ephemeral_secret,transcript_hash,responder_signing_public,
                    initiator_signing_public,initiator_ephemeral_public,expected_head,
                    expected_seq,new_pseudonym,record_wire,created_at,expires_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
                params![
                    row.challenge_id,
                    row.account_id,
                    row.request_digest,
                    row.request_blob,
                    row.challenge_blob,
                    row.responder_ephemeral_secret,
                    row.transcript_hash,
                    row.responder_signing_public,
                    row.initiator_signing_public,
                    row.initiator_ephemeral_public,
                    row.expected_head,
                    row.expected_seq as i64,
                    row.new_pseudonym,
                    row.record_wire,
                    row.created_at,
                    row.expires_at,
                ],
            )?;
            conn.execute(
                "DELETE FROM enrollment_challenges WHERE challenge_id=?1",
                params![row.challenge_id],
            )?;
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO cloud_state(id,purged) VALUES(1,1) ON CONFLICT(id) DO UPDATE SET purged=1", [])?;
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
    /// must SURVIVE has to be named in `KEEP` where the decision is visible.
    pub fn clear_for_unenroll(&self) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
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
                    "INSERT INTO {UNENROLL_FLOORED_TABLE}(id,reserved_through) VALUES(1,0)
                     ON CONFLICT(id) DO UPDATE SET reserved_through=0"
                ),
                [],
            )?;
            conn.execute("DELETE FROM sqlite_sequence WHERE name='generations'", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_pending_purge(&self, row: PendingPurge) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
            let pending = conn
                .query_row(
                    "SELECT account_id FROM pending_purge WHERE id=1 AND state='DISPATCHED'",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            if pending.as_deref() != Some(account_id.as_slice()) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            conn.execute(
                "INSERT INTO cloud_state(id,purged) VALUES(1,1)
                 ON CONFLICT(id) DO UPDATE SET purged=1",
                [],
            )?;
            conn.execute("DELETE FROM pending_purge WHERE id=1", [])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_rotation_wal(&self, row: &RotationWalRow) -> Result<(), EngramStoreError> {
        let new_epoch = i64::from(row.new_epoch);
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE rotation_wal SET state=?1,updated_at=unixepoch()
                 WHERE id=1 AND derivation_seed=?2 AND state=?3",
                params![next.as_str(), derivation_seed, current.state.as_str()],
            )?;
            if changed != 1 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn clear_rotation_wal(&self, derivation_seed: [u8; 32]) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "DELETE FROM rotation_wal WHERE id=1 AND derivation_seed=?1",
                params![derivation_seed],
            )?;
            if changed != 1 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn put_pending_recovery_confirm(
        &self,
        row: &PendingRecoveryConfirm,
    ) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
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
        self.inner.with_conn_fenced(|conn| {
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
                    return Err(rusqlite::Error::InvalidQuery)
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
                return Err(rusqlite::Error::InvalidQuery);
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
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM pending_recovery_confirm WHERE id=1", [])?;
            Ok(())
        })?;
        Ok(())
    }

    /// Explicit recovery confirmation clears the dedicated exact-record witness.
    pub fn complete_recovery_confirmation(&self) -> Result<(), EngramStoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM pending_recovery_confirm WHERE id=1", [])?;
            Ok(())
        })?;
        Ok(())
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
    use cortexkit_store_types::{Isolation, StorageBackend};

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
    fn newest_published_generation_distinguishes_empty_from_unreadable() {
        let (dir, store) = store();
        assert!(
            store.newest_published_generation().unwrap().is_none(),
            "an empty generations table must report no published head"
        );

        let seq = store
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x11; 16],
                [0x22; 32],
                [0x33; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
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
            .record_generation(
                store.reserve_generation().unwrap(),
                [0xA1; 16],
                [0xA2; 32],
                [0xA3; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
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
        assert!(s.latest_generation().unwrap().is_none());
        let seq1 = s
            .record_generation(
                s.reserve_generation().unwrap(),
                [1; 16],
                [0xA1; 32],
                [0xB1; 16],
                0,
                ChunkPolicy::ContentDefined,
                3,
                1000,
            )
            .unwrap();
        let seq2 = s
            .record_generation(
                s.reserve_generation().unwrap(),
                [2; 16],
                [0xA2; 32],
                [0xB2; 16],
                1,
                ChunkPolicy::Fixed256K,
                3,
                1000,
            )
            .unwrap();
        assert!(seq2 > seq1, "device_seq must advance");
        let (seq, hash, published) = s.latest_generation().unwrap().unwrap();
        assert_eq!(seq, seq2);
        assert_eq!(hash, [0xA2; 32]);
        assert!(!published);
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
            s.published_generation_before(seq2)
                .unwrap()
                .unwrap()
                .device_seq,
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
            .record_generation(
                s.reserve_generation().unwrap(),
                [2; 16],
                [0xA3; 32],
                [0xB3; 16],
                1,
                ChunkPolicy::Fixed256K,
                1,
                1,
            )
            .is_err());
    }

    #[test]
    fn generation_capture_skips_distinguish_legacy_clean_and_structural_causes() {
        let (dir, store) = store();
        let clean = store
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x11; 16],
                [0x12; 32],
                [0x13; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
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
                cause: GenerationCaptureSkipCause::UnimplementedMechanism,
                reason: "owner-export capture is unimplemented".into(),
            },
            GenerationCaptureSkip {
                entry_id: "alpha/local".into(),
                cause: GenerationCaptureSkipCause::ExcludedRootSymlink,
                reason: "device-local root was a symlink".into(),
            },
            GenerationCaptureSkip {
                entry_id: "alpha/tree".into(),
                cause: GenerationCaptureSkipCause::NonRegularFilesystemEntry,
                reason: "events.fifo has no restorable file content".into(),
            },
        ];
        let skipped = store
            .record_generation_with_skips(
                store.reserve_generation().unwrap(),
                [0x21; 16],
                [0x22; 32],
                [0x23; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
                &expected,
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
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x41; 16],
                [0x42; 32],
                [0x43; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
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

        let store = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            store.schema_head().unwrap(),
            EngramStore::binary_schema_head()
        );
        let row = store.generation(Some(1)).unwrap().unwrap();
        assert_eq!(row.new_objects, None);
        assert_eq!(row.new_bytes, None);
        assert_eq!(row.entry_new, None);
    }

    #[test]
    fn capture_attempt_cost_distinguishes_absence_zero_and_publication_recovery() {
        let (_dir, store) = store();
        assert!(store.capture_attempt().unwrap().is_none());

        store
            .record_capture_attempt(
                Some("capture_failed"),
                Some("unmeasured"),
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
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x41; 16],
                [0x42; 32],
                [0x43; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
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

    #[test]
    fn each_capture_attempt_persists_the_caller_that_started_it() {
        let (_dir, store) = store();

        store
            .record_capture_attempt(
                Some("stale_dedup_plan"),
                Some("publishing"),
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
                Some("stale_dedup_plan"),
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
            .record_capture_attempt(None, None, CaptureCaller::Scheduler)
            .unwrap();
        let succeeded = store.capture_attempt().unwrap().unwrap();
        assert_eq!(
            succeeded.caller,
            CaptureCaller::Scheduler,
            "a success carries its caller too, or the row can only attribute failures"
        );
        assert_eq!(succeeded.consecutive_failures, 0);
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

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_refusal_latch_counts_attempts_and_keeps_generation_position() {
        let (_dir, s) = store();
        assert_eq!(s.capture_refusal_status().unwrap(), None);

        s.record_capture_refusal(&[
            ("beta".into(), "descriptor rejected: eof".into()),
            ("gamma".into(), "descriptor metadata unreadable".into()),
        ])
        .unwrap();
        let first = s.capture_refusal_status().unwrap().unwrap();
        assert_eq!(first.count, 1);
        assert_eq!(first.generation_before_refusal, None);
        assert_eq!(first.last_successful_generation, None);
        assert_eq!(
            first.modules,
            vec![
                CaptureRefusalModule {
                    module_id: "beta".into(),
                    reason: "descriptor rejected: eof".into(),
                },
                CaptureRefusalModule {
                    module_id: "gamma".into(),
                    reason: "descriptor metadata unreadable".into(),
                },
            ]
        );

        let generation = s
            .record_generation(
                s.reserve_generation().unwrap(),
                [0x31; 16],
                [0x32; 32],
                [0x33; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
            )
            .unwrap();
        s.record_capture_refusal(&[("delta".into(), "descriptor rejected: shape".into())])
            .unwrap();
        let second = s.capture_refusal_status().unwrap().unwrap();
        assert_eq!(second.count, 2);
        assert_eq!(second.generation_before_refusal, Some(generation));
        assert_eq!(second.last_successful_generation, Some(generation));
        assert_eq!(
            second.modules,
            vec![CaptureRefusalModule {
                module_id: "delta".into(),
                reason: "descriptor rejected: shape".into(),
            }]
        );
    }

    #[test]
    fn migration_22_leaves_a_legacy_store_without_a_refusal_latch() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                conn.execute_batch(
                    "DROP TABLE capture_refusal_modules;
                     DROP TABLE capture_refusal_latch;",
                )?;
                let migration = MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 22)
                    .expect("capture refusal migration");
                conn.execute_batch(migration.statements)?;
                Ok(())
            })
            .unwrap();

        assert_eq!(s.capture_refusal_status().unwrap(), None);
    }

    #[test]
    fn generation_watermark_migration_uses_vacuumed_autoincrement_high_water() {
        let (_dir, s) = store();
        s.inner
            .with_conn_fenced(|conn| {
                // Recreate generation data from before the
                // `generation_seq_watermark` table was added.
                conn.execute_batch("DROP TABLE generation_seq_watermark;")?;
                for fill in 1u8..=3 {
                    conn.execute(
                        "INSERT INTO generations
                         (pub_id, commit_hash, manifest_object_id, entry_count, staged_bytes,
                          published, created_at)
                         VALUES (?1, ?2, ?3, 1, 1, 0, 1)",
                        params![[fill; 16], [fill; 32], [fill.wrapping_add(16); 16]],
                    )?;
                }
                conn.execute("DELETE FROM generations WHERE device_seq = 3", [])?;
                Ok(())
            })
            .unwrap();
        s.inner
            .with_conn(|conn| {
                conn.execute_batch("VACUUM")?;
                Ok(())
            })
            .unwrap();
        s.inner
            .with_conn_fenced(|conn| {
                let migration = MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 20)
                    .expect("generation watermark migration");
                conn.execute_batch(migration.statements)?;
                Ok(())
            })
            .unwrap();

        let reservation = s.reserve_generation().unwrap();
        assert_eq!(
            reservation.device_seq(),
            4,
            "migration must floor allocation on the deleted AUTOINCREMENT identity"
        );
        assert_eq!(
            reservation.parent_commit_hash(),
            None,
            "a surviving unpublished row cannot be a signed cloud parent"
        );
        let seq = s
            .record_generation(
                reservation,
                [4; 16],
                [4; 32],
                [20; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
            )
            .unwrap();
        assert_eq!(seq, 4);
        assert_eq!(s.generation(Some(4)).unwrap().unwrap().device_seq, 4);
    }

    #[test]
    fn complete_publication_moves_generation_and_cursor_together() {
        let (_dir, s) = store();
        let seq = s
            .record_generation(
                s.reserve_generation().unwrap(),
                [3; 16],
                [0xA3; 32],
                [0xB3; 16],
                2,
                ChunkPolicy::ContentDefined,
                5,
                1_000,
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
            .record_generation(
                s.reserve_generation().unwrap(),
                pub_id,
                commit_hash,
                [0x63; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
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
    fn observed_retired_head_becomes_parent_and_retires_later_plans_atomically() {
        let (_dir, s) = store();
        let retired_commit = [0x71; 32];
        s.reserve_generation().unwrap();
        s.backfill_generation_retirement(
            1,
            [0x70; 16],
            retired_commit,
            "operator_backfill: test evidence",
        )
        .unwrap();
        let later = s
            .record_generation(
                s.reserve_generation().unwrap(),
                [0x72; 16],
                [0x73; 32],
                [0x74; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                1,
            )
            .unwrap();

        let retired = s
            .reconcile_observed_retired_head(retired_commit, [0x75; 16], 3, 1)
            .unwrap();
        assert_eq!(retired, vec![(later, [0x72; 16])]);
        assert!(s.generation(Some(later)).unwrap().is_none());
        let head = s.newest_publication_head().unwrap().unwrap();
        assert_eq!(head.device_seq, 1);
        assert_eq!(head.object_id, [0x75; 16]);
        assert_eq!(head.commit_hash, retired_commit);
        assert_eq!(head.key_epoch, 3);
        assert_eq!(
            s.reserve_generation().unwrap().parent_commit_hash(),
            Some(retired_commit)
        );
    }

    #[test]
    fn complete_publication_rolls_back_when_cursor_write_fails() {
        let (_dir, s) = store();
        let seq = s
            .record_generation(
                s.reserve_generation().unwrap(),
                [4; 16],
                [0xA4; 32],
                [0xB4; 16],
                2,
                ChunkPolicy::ContentDefined,
                5,
                1_000,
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

        assert!(s.complete_publication(seq, 700, 4, 12, [0xC4; 16]).is_err());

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
                .pending_restore_unit_run("session", "s-1", 7)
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
    fn staging_journal_roundtrip_and_delete() {
        let (_dir, s) = store();
        assert!(s.get_staging_journal([1; 16]).unwrap().is_none());
        s.put_staging_journal([1; 16], [2; 16], b"sealed-bytes")
            .unwrap();
        let (oid, blob) = s.get_staging_journal([1; 16]).unwrap().unwrap();
        assert_eq!(oid, [2; 16]);
        assert_eq!(blob, b"sealed-bytes");
        // Upsert replaces.
        s.put_staging_journal([1; 16], [3; 16], b"resealed")
            .unwrap();
        let (oid, blob) = s.get_staging_journal([1; 16]).unwrap().unwrap();
        assert_eq!(oid, [3; 16]);
        assert_eq!(blob, b"resealed");
        s.delete_staging_journal([1; 16]).unwrap();
        assert!(s.get_staging_journal([1; 16]).unwrap().is_none());
    }

    #[test]
    fn dedup_map_single_row_upsert() {
        let (_dir, s) = store();
        assert!(s.get_dedup_map().unwrap().is_none());
        s.put_dedup_map([1; 16], b"map-v1").unwrap();
        s.put_dedup_map([2; 16], b"map-v2").unwrap();
        let (oid, blob) = s.get_dedup_map().unwrap().unwrap();
        assert_eq!(oid, [2; 16]);
        assert_eq!(blob, b"map-v2");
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
                classification_blob: Some(vec![1, 2, 3]),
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
            s.append_session_record(session, "host", Some(0), 3, |_| Ok(b"one".to_vec()))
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
        s.append_session_record(session, "mc", Some(0), 4, |_| Ok(b"snap".to_vec()))
            .unwrap();
        s.append_session_record(session, "host", Some(3), 3, |_| Ok(b"two".to_vec()))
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
            s.append_session_record(session, "host", Some(6), 1, |_| Ok(b"x".to_vec()))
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
            .append_session_record(session, "host", Some(0), 3, |_| Ok(b"one".to_vec()))
            .is_err());
        assert!(s.session_stream_offsets(session).unwrap().is_empty());
        assert!(
            session_wal_rows(&s, session).is_empty(),
            "failure writing the offset must roll back the record too"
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
    fn writer_fold_state_and_cumulative_index_round_trip() {
        let (_dir, s) = store();
        let session_ref = [5; 16];
        assert!(s.writer_fold_state(session_ref).unwrap().is_none());
        assert!(s
            .writer_cumulative_archive_index(session_ref)
            .unwrap()
            .is_none());

        let state = WriterFoldState {
            session_ref,
            barrier_count: 64,
            tail_bytes: 4 * 1024 * 1024,
            last_fold_unix_ms: 1234,
        };
        s.put_writer_fold_state(&state).unwrap();
        s.put_writer_cumulative_archive_index(session_ref, &[1, 2, 3])
            .unwrap();
        assert_eq!(s.writer_fold_state(session_ref).unwrap(), Some(state));
        assert_eq!(
            s.writer_cumulative_archive_index(session_ref).unwrap(),
            Some(vec![1, 2, 3])
        );

        s.put_pending_writer_fold(session_ref, 9, &[4, 5, 6])
            .unwrap();
        assert_eq!(
            s.pending_writer_fold(session_ref).unwrap(),
            Some(PendingWriterFold {
                claim_seq: 9,
                archive_index: vec![4, 5, 6],
            })
        );
        s.commit_pending_writer_fold(session_ref).unwrap();
        assert!(s.pending_writer_fold(session_ref).unwrap().is_none());
        assert_eq!(
            s.writer_cumulative_archive_index(session_ref).unwrap(),
            Some(vec![4, 5, 6])
        );
    }

    #[test]
    fn migration_46_replaces_pending_columns_and_preserves_fold_bookkeeping() {
        let (_dir, s) = store();
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("DROP TABLE writer_fold_state; DROP TABLE writer_fold_watermarks; DROP TABLE completed_tail_uploads;")?;
            conn.execute_batch(MIGRATIONS.iter().find(|m| m.version == 13).unwrap().statements)?;
            conn.execute("INSERT INTO writer_fold_state(session_ref,barrier_count,tail_bytes,last_fold_unix_ms,cumulative_archive_index,pending_claim_seq,pending_archive_index) VALUES(?1,64,4096,1234,X'010203',9,X'04FF00800506')", params![[5u8; 16]])?;
            conn.execute_batch(MIGRATIONS.iter().find(|m| m.version == 46).unwrap().statements)?;
            assert!(conn.prepare("SELECT pending_claim_seq,pending_archive_index FROM writer_fold_state").is_err());
            Ok(())
        }).unwrap();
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
            s.writer_cumulative_archive_index([5; 16]).unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            s.pending_writer_fold([5; 16]).unwrap(),
            Some(PendingWriterFold {
                claim_seq: 9,
                archive_index: vec![4, 255, 0, 128, 5, 6]
            })
        );
        assert!(s.pending_writer_fold_plan([5; 16]).is_err());
        assert!(s
            .put_writer_fold_plan([5; 16], &sample_fold_plan(), &[])
            .is_err());
        s.commit_pending_writer_fold([5; 16]).unwrap();
        assert_eq!(
            s.writer_cumulative_archive_index([5; 16]).unwrap(),
            Some(vec![4, 255, 0, 128, 5, 6])
        );
        assert!(s.pending_writer_fold([5; 16]).unwrap().is_none());
    }

    fn sample_fold_plan() -> WriterFoldPlan {
        WriterFoldPlan {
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

    #[test]
    fn enrollment_challenge_consumes_into_one_idempotent_intent() {
        let (_dir, s) = store();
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
        s.put_enrollment_challenge(&challenge).unwrap();
        assert_eq!(
            s.enrollment_challenge([1; 32]).unwrap(),
            Some(challenge.clone())
        );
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
        store.clear_publication_attempt(7).unwrap();
        assert!(store.publication_attempt(7).unwrap().is_none());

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
        store.clear_publication_replan_exclusions().unwrap();
        assert!(store.publication_replan_exclusions().unwrap().is_empty());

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
        store.clear_publication_claim_batches([1; 16]).unwrap();
        assert!(store.publication_claim_batches([1; 16]).unwrap().is_empty());
        assert!(store.publication_reservation([1; 16]).unwrap().is_none());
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

        // Completion and stale-plan recovery both clear through this call.
        store.clear_publication_claim_batches(completed).unwrap();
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
        s.record_generation(
            s.reserve_generation().unwrap(),
            [id; 16],
            [id; 32],
            [id; 16],
            0,
            ChunkPolicy::ContentDefined,
            1,
            1,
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
            conn.execute_batch("DROP TABLE staging_journal; DROP TABLE dedup_map; DROP TABLE generations; DROP TABLE journal_chain; DROP TABLE root_store; DROP TABLE session_watermarks; DROP TABLE writer_claim_watermarks; DROP TABLE session_roots; DROP TABLE lease_state; DROP TABLE writer_upload_watermarks;")?;
            Ok(())
        }).unwrap();
        assert!(s.get_staging_journal([0; 16]).is_err());
        assert!(s.get_dedup_map().is_err());
        assert!(s.published_generation_before(2).is_err());
        assert!(s.latest_generation().is_err());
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
        s.record_generation(
            second,
            [2; 16],
            [2; 32],
            [2; 16],
            0,
            ChunkPolicy::ContentDefined,
            1,
            1,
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
        s.put_staging_journal([1; 16], [1; 16], b"journal").unwrap();
        s.put_dedup_map([1; 16], b"map").unwrap();
        s.put_session_root(&SessionRootRow {
            session_ref: [1; 16],
            last_verified_token_hash: [1; 32],
            token_seq: 1,
        })
        .unwrap();
        s.inner.with_conn_fenced(|conn| {
            conn.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE staging_journal SET object_id=x'01'; UPDATE dedup_map SET object_id=x'01'; UPDATE generations SET commit_hash=x'01'; UPDATE session_roots SET last_verified_token_hash=x'01'; INSERT INTO journal_chain VALUES(1, 1, x'01'); INSERT INTO lease_state(session_ref, state, last_token_hash, updated_at) VALUES(zeroblob(16), 'unknown', x'01', 1);")?;
            Ok(())
        }).unwrap();
        assert!(s.get_staging_journal([1; 16]).is_err());
        assert!(s.get_dedup_map().is_err());
        assert!(s.latest_generation().is_err());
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
        assert!(s.list_published_generations().is_err());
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
            Err::<(), _>(rusqlite::Error::InvalidQuery)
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
        s.record_capture_attempt(Some("nothing_to_capture"), None, CaptureCaller::Scheduler)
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
