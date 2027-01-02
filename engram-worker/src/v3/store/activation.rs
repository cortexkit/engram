//! The claim index and deadline migration runs before account dispatch.
use super::*;
use crate::rows_sql::{RowsError, R};
use crate::v3::settlement;
use engram_core::cloud::v3::decide::{MAX_RESERVATION_MS, SESSION_CLAIM_TTL_MS};

pub(super) const INDEXES: &[(&str, &str)] = &[
    (
        "v3_reservations_state_expires_at",
        "v3_reservations(state,expires_at)",
    ),
    (
        "v3_claim_batches_state_domain_expires_at",
        "v3_claim_batches(state,domain,expires_at)",
    ),
    ("v3_uncharged_min_deadline", "v3_uncharged(min_deadline)"),
    ("v3_uncharged_first_id", "v3_uncharged(first_id)"),
];

pub(super) const ALARM_INDEXES: &[(&str, &str)] = &[
    (
        "v3_generations_state_key",
        "v3_generations(state,device,rank)",
    ),
    (
        "v3_pin_events_generation",
        "v3_pin_events(device,rank,event_seq)",
    ),
    (
        "v3_pin_events_unscoped",
        "v3_pin_events(event_seq) WHERE device IS NULL OR rank IS NULL",
    ),
];
const ADD_MIN_DEADLINE: &str = "ALTER TABLE v3_uncharged ADD COLUMN min_deadline INTEGER";
const ADD_FIRST_ID: &str = "ALTER TABLE v3_uncharged ADD COLUMN first_id BLOB";
const ADD_UNCHARGED_DEADLINE: &str =
    "ALTER TABLE v2_registers ADD COLUMN uncharged_deadline INTEGER";
const ADD_CLAIM_HIGH_WATER: &str =
    "ALTER TABLE v2_registers ADD COLUMN claim_expiry_high_water INTEGER NOT NULL DEFAULT 0";
const ADD_PRUNE_SEED: &str =
    "ALTER TABLE v2_registers ADD COLUMN reservation_prune_seeded INTEGER NOT NULL DEFAULT 1";
const ADD_AUDIT_MUTATION_SEQ: &str =
    "ALTER TABLE v2_registers ADD COLUMN audit_mutation_seq INTEGER NOT NULL DEFAULT 0";
const ADD_GENERATION_NEW_BYTES: &str = "ALTER TABLE v3_generations ADD COLUMN new_bytes INTEGER";
const ADD_GENERATION_SIZE_BYTES: &str = "ALTER TABLE v3_generations ADD COLUMN size_bytes INTEGER";
const ADD_CONTAINER_MOVED: &str = "ALTER TABLE v3_containers ADD COLUMN moved INTEGER";
const ADD_REPLACEMENT_DEADLINE: &str =
    "ALTER TABLE v3_containers ADD COLUMN replacement_deadline INTEGER";
const ADD_REPLACEMENT_ATTEMPT: &str =
    "ALTER TABLE v3_containers ADD COLUMN replacement_attempt BLOB";
pub(super) const REPLACEMENT_DEADLINE_INDEX: &str = "CREATE INDEX IF NOT EXISTS v3_replacement_deadline ON v3_containers(replacement_deadline,session_ref) WHERE replacement_deadline IS NOT NULL";
pub(super) const REPLACEMENT_RECEIPT_INDEX: &str = "CREATE INDEX IF NOT EXISTS v3_replacement_receipt_due ON v3_session_headers(replacement_receipt_due,session_ref) WHERE replacement_receipt_due IS NOT NULL";

fn schema_error(error: Refusal) -> RowsError {
    RowsError::Storage(format!("claim schema: {}", error.code()))
}

/// Returns false for an unenrolled DO: a challenge or failed enrollment must
/// not create account state. Signed genesis initializes the schema separately.
pub(crate) fn activate_claim_schema<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    if rows.account_wipe_state()?.is_none() {
        return Ok(false);
    }
    // Install the migration cursor with the legacy floor schema, before
    // preparing the shared store schema. Do this before requests can fork
    // their row handle for an ownership transaction.
    super::install_legacy_floor_schema(rows)?;
    if !ready_account_lost_its_heads(rows)? {
        SqlStore::existing(rows)
            .prepare_store_schema()
            .map_err(schema_error)?;
    }
    let floor = now.saturating_add(MAX_RESERVATION_MS.max(SESSION_CLAIM_TTL_MS));
    prepare_claim_schema(rows, floor, now)?;
    Ok(true)
}

/// A ready account always has the table with each device's newest backup. If it
/// is missing, creating an empty one here would make `/state` answer that no
/// device has a backup; without it, `/state` fails as `unavailable`.
fn ready_account_lost_its_heads<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    let store = SqlStore::existing(rows);
    if has_column(&store, "v3_floors", "head").map_err(schema_error)? {
        return Ok(false);
    }
    // Older accounts have no such column yet, so don't read the whole row.
    if !has_column(&store, "v2_registers", "v3_ready").map_err(schema_error)? {
        return Ok(false);
    }
    rows.counting()
        .query_typed::<serde::de::IgnoredAny>(
            "SELECT id FROM v2_registers WHERE id=1 AND v3_ready<>0",
            &[],
        )
        .map(|ready| !ready.is_empty())
        .map_err(RowsError::Storage)
}

/// A new incarnation cannot have outstanding receipts. On re-enrollment,
/// the preceding purge must finish its late-upload drain before genesis.
pub(crate) fn prepare_genesis_claim_schema<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    let store = SqlStore::existing(rows);
    for statement in SCHEMA {
        store.exec(statement, &[]).map_err(schema_error)?;
    }
    store.check_chat_tail_schema().map_err(schema_error)?;
    // Purge empties tables but keeps their schemas. Resolve the column names
    // without scanning the catalog, installing only those still missing.
    for (table, column, alter) in [
        ("v3_uncharged", "min_deadline", ADD_MIN_DEADLINE),
        ("v3_uncharged", "first_id", ADD_FIRST_ID),
        ("v2_registers", "uncharged_deadline", ADD_UNCHARGED_DEADLINE),
        (
            "v2_registers",
            "claim_expiry_high_water",
            ADD_CLAIM_HIGH_WATER,
        ),
        ("v2_registers", "reservation_prune_seeded", ADD_PRUNE_SEED),
        ("v3_generations", "new_bytes", ADD_GENERATION_NEW_BYTES),
        ("v3_generations", "size_bytes", ADD_GENERATION_SIZE_BYTES),
        ("v3_containers", "moved", ADD_CONTAINER_MOVED),
        (
            "v3_containers",
            "replacement_deadline",
            ADD_REPLACEMENT_DEADLINE,
        ),
        (
            "v3_containers",
            "replacement_attempt",
            ADD_REPLACEMENT_ATTEMPT,
        ),
    ] {
        match rows.counting().query_typed::<serde::de::IgnoredAny>(
            &format!("SELECT {column} FROM {table} LIMIT 0"),
            &[],
        ) {
            Ok(_) => {}
            Err(error) if error.contains("no such column") => {
                store.exec(alter, &[]).map_err(schema_error)?;
            }
            Err(error) => return Err(RowsError::Storage(error)),
        }
    }
    // The column defaults already express the empty state: zero high-water,
    // no uncharged cutoff, and no terminal reservations to schedule for pruning.
    create_deadline_indexes(&store).map_err(schema_error)?;
    let (name, target) = uncharged_first_id_index().map_err(schema_error)?;
    store
        .exec(
            &format!("CREATE UNIQUE INDEX IF NOT EXISTS {name} ON {target}"),
            &[],
        )
        .map_err(schema_error)?;
    create_indexes(&store, ALARM_INDEXES).map_err(schema_error)?;
    store
        .exec(REPLACEMENT_DEADLINE_INDEX, &[])
        .map_err(schema_error)?;
    prepare_session_schema(&store).map_err(schema_error)?;
    prepare_audit_schema(&store).map_err(schema_error)
}

pub(super) fn prepare_claim_schema<B: SqlBackend>(
    rows: &SqlRows<B>,
    floor: u64,
    now: u64,
) -> R<()> {
    let store = SqlStore::existing(rows);
    // The high-water column is installed with its seed in the same transaction
    // as the backfills, so it also marks a completed migration across restarts.
    if !has_column(&store, "v2_registers", "claim_expiry_high_water").map_err(schema_error)? {
        store
            .transaction(|| migrate(&store, floor))
            .map_err(schema_error)?;
    }
    // Accounts can already have the deadline migration but still have dense
    // pages with no indexed bounds. Commit the bounds and their marker together.
    if !has_column(&store, "v3_uncharged", "first_id").map_err(schema_error)? {
        store
            .transaction(|| migrate_uncharged_bounds(&store))
            .map_err(schema_error)?;
    }
    // The previous scheduler could leave an idle account with terminal rows
    // but no expiry task. Commit its deadline and the migration marker together.
    if !has_column(&store, "v2_registers", "reservation_prune_seeded").map_err(schema_error)? {
        rows.atomic(|| {
            settlement::seed_reservation_pruning(rows, now)?;
            store.exec(ADD_PRUNE_SEED, &[]).map_err(schema_error)
        })?;
    }
    // A generation row cannot recover the sizes of its original uploads.
    // Leave pre-upgrade rows NULL instead of reporting them as zero bytes.
    if !has_column(&store, "v3_generations", "new_bytes").map_err(schema_error)? {
        store
            .exec(ADD_GENERATION_NEW_BYTES, &[])
            .map_err(schema_error)?;
    }
    if !has_column(&store, "v3_generations", "size_bytes").map_err(schema_error)? {
        store
            .exec(ADD_GENERATION_SIZE_BYTES, &[])
            .map_err(schema_error)?;
    }
    // NULL is the answer for every container from before the column: nobody
    // noted a move. Adding a nullable column reads and writes no row.
    if !has_column(&store, "v3_containers", "moved").map_err(schema_error)? {
        store.exec(ADD_CONTAINER_MOVED, &[]).map_err(schema_error)?;
    }
    for (column, alter) in [
        ("replacement_deadline", ADD_REPLACEMENT_DEADLINE),
        ("replacement_attempt", ADD_REPLACEMENT_ATTEMPT),
    ] {
        if !has_column(&store, "v3_containers", column).map_err(schema_error)? {
            store.exec(alter, &[]).map_err(schema_error)?;
        }
    }
    store
        .exec(REPLACEMENT_DEADLINE_INDEX, &[])
        .map_err(schema_error)?;
    // Each activation re-runs these idempotent statements instead of probing
    // `sqlite_master` first: the catalog has no index, so every probe reads
    // every table, index and trigger row, and a cold object pays that on its
    // first request. A statement that finds its object already present reads
    // no row, and one that finds it missing still repairs a database an older
    // Worker wrote.
    store
        .transaction(|| create_indexes(&store, ALARM_INDEXES))
        .map_err(schema_error)?;
    // Older accounts may not have opened a session yet. Prepare those tables
    // before dispatch so session requests and alarms don't repeat the DDL.
    store
        .transaction(|| prepare_session_schema(&store))
        .map_err(schema_error)?;
    prepare_audit_schema(&store).map_err(schema_error)
}

fn prepare_session_schema<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    for sql in super::super::sessions::SCHEMA {
        store.exec(sql, &[])?;
    }
    if !has_column(store, "v3_session_headers", "replacement_receipt_due")? {
        store.exec(
            "ALTER TABLE v3_session_headers ADD COLUMN replacement_receipt_due INTEGER",
            &[],
        )?;
    }
    store.exec(REPLACEMENT_RECEIPT_INDEX, &[])
}

fn prepare_audit_schema<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    // Resolve the column without reading the full register schema on genesis.
    let installed = match store.rows.counting().query_typed::<serde::de::IgnoredAny>(
        "SELECT audit_mutation_seq FROM v2_registers LIMIT 0",
        &[],
    ) {
        Ok(_) => true,
        Err(error) if error.contains("no such column: audit_mutation_seq") => false,
        Err(error) => return Err(storage_error(error)),
    };
    if !installed {
        // A database without the column never had the row triggers.
        return store.transaction(|| {
            store.exec(ADD_AUDIT_MUTATION_SEQ, &[])?;
            // A full purge deletes the register row before the reservation and
            // claim-batch rows, so its own transition to purging is the step
            // that tells an in-flight audit the account changed.
            store.exec(
                "CREATE TRIGGER v2_registers_audit_purge AFTER UPDATE OF purging ON v2_registers
                 WHEN OLD.purging=0 AND NEW.purging=1
                 BEGIN UPDATE v2_registers SET audit_mutation_seq=audit_mutation_seq+1 WHERE id=1; END",
                &[],
            )
        });
    }
    drop_audit_row_triggers(store)
}

const AUDIT_ROW_TRIGGERS: [&str; 6] = [
    "v3_reservations_audit_INSERT",
    "v3_reservations_audit_UPDATE",
    "v3_reservations_audit_DELETE",
    "v3_claim_batches_audit_INSERT",
    "v3_claim_batches_audit_UPDATE",
    "v3_claim_batches_audit_DELETE",
];

/// Remove the per-row audit triggers that accounts may still carry. Each
/// added one write of `v2_registers.audit_mutation_seq` (the quota-audit
/// sequence) for every reservation or claim-batch row written;
/// `SqlStore::apply` and the pruning pages now advance the sequence once per
/// transaction instead. A Worker version that relied on these triggers finds
/// the column present and does not reinstall them, so if one is redeployed its
/// writes leave the sequence unchanged and its quota audit can compare a
/// listing that a concurrent write moved.
///
/// Each activation drops them with `DROP TRIGGER IF EXISTS`, which reads no
/// row when they are already gone. Checking `sqlite_master` first would scan
/// the whole catalog on every cold start. A database without the sequence
/// column never had these triggers, so `prepare_audit_schema` skips this there.
fn drop_audit_row_triggers<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    store.transaction(|| {
        for name in AUDIT_ROW_TRIGGERS {
            store.exec(&format!("DROP TRIGGER IF EXISTS {name}"), &[])?;
        }
        Ok(())
    })
}

/// Whether `table` has `column`. Selecting the column with `LIMIT 0` fails to
/// prepare when either is missing and reads no row otherwise, whereas
/// `pragma_table_info` reads one row per column of the table. Both names are
/// constants of this module, never request input.
fn has_column<B: SqlBackend>(store: &SqlStore<'_, B>, table: &str, column: &str) -> Result<bool> {
    match store
        .rows
        .counting()
        .query_typed::<serde::de::IgnoredAny>(&format!("SELECT {column} FROM {table} LIMIT 0"), &[])
    {
        Ok(_) => Ok(true),
        Err(error) if error.contains("no such column") || error.contains("no such table") => {
            Ok(false)
        }
        Err(error) => Err(storage_error(error)),
    }
}

fn migrate<B: SqlBackend>(store: &SqlStore<'_, B>, floor: u64) -> Result<()> {
    if !has_column(store, "v3_uncharged", "min_deadline")? {
        store.exec(ADD_MIN_DEADLINE, &[])?;
    }
    if !has_column(store, "v2_registers", "uncharged_deadline")? {
        store.exec(ADD_UNCHARGED_DEADLINE, &[])?;
    }
    create_deadline_indexes(store)?;
    backfill_uncharged(store)?;
    store.exec(ADD_CLAIM_HIGH_WATER, &[])?;
    store.exec(
        "UPDATE v2_registers SET claim_expiry_high_water=MAX(?,COALESCE((SELECT MAX(expires_at) FROM v3_claim_batches),0)) WHERE id=1",
        &[number(floor)?],
    )
}

fn create_deadline_indexes<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    create_indexes(
        store,
        INDEXES
            .iter()
            .filter(|(name, _)| *name != "v3_uncharged_first_id"),
    )
}

fn create_indexes<'a, B: SqlBackend>(
    store: &SqlStore<'_, B>,
    indexes: impl IntoIterator<Item = &'a (&'static str, &'static str)>,
) -> Result<()> {
    for (name, target) in indexes {
        store.exec(
            &format!("CREATE INDEX IF NOT EXISTS {name} ON {target}"),
            &[],
        )?;
    }
    Ok(())
}

fn backfill_uncharged<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    visit_uncharged_chunks(store, |chunk, bytes| {
        let min = uncharged::decode_page(bytes)?
            .into_iter()
            .map(|(_, at)| at.saturating_add(UNCHARGED_RETAIN_MS))
            .min()
            .map(number)
            .transpose()?
            .unwrap_or(SqlParam::Null);
        store.exec(
            "UPDATE v3_uncharged SET min_deadline=? WHERE chunk=?",
            &[min, chunk.into()],
        )
    })?;
    store.exec(
        "UPDATE v2_registers SET uncharged_deadline=(SELECT MIN(min_deadline) FROM v3_uncharged) WHERE id=1",
        &[],
    )
}

fn migrate_uncharged_bounds<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    store.exec(ADD_FIRST_ID, &[])?;
    visit_uncharged_chunks(store, |chunk, bytes| {
        if let Some((first, _)) = uncharged::decode_page(bytes)?.first() {
            store.exec(
                "UPDATE v3_uncharged SET first_id=? WHERE chunk=?",
                &[blob(*first), chunk.into()],
            )
        } else {
            store.exec("DELETE FROM v3_uncharged WHERE chunk=?", &[chunk.into()])
        }
    })?;
    let (name, target) = uncharged_first_id_index()?;
    store.exec(&format!("CREATE UNIQUE INDEX {name} ON {target}"), &[])
}

fn uncharged_first_id_index() -> Result<(&'static str, &'static str)> {
    INDEXES
        .iter()
        .find(|(name, _)| *name == "v3_uncharged_first_id")
        .copied()
        .ok_or(Refusal::SetCorrupt)
}

fn visit_uncharged_chunks<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    mut visit: impl FnMut(i64, &[u8]) -> Result<()>,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Chunk {
        chunk: i64,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    }
    let mut after = -1i64;
    while let Some(chunk) = store
        .query::<Chunk>(
            "SELECT chunk,bytes FROM v3_uncharged WHERE chunk>? ORDER BY chunk LIMIT 1",
            &[after.into()],
        )?
        .pop()
    {
        visit(chunk.chunk, &chunk.bytes)?;
        after = chunk.chunk;
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
    use std::sync::Arc;

    #[test]
    fn rolled_back_store_schema_is_not_cached() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("schema rollback".into()))),
        ));
        let store = SqlStore::existing(&rows);
        let failed: R<()> = rows.atomic(|| {
            store.prepare_store_schema().map_err(schema_error)?;
            Err(RowsError::Conflict("forced rollback".into()))
        });
        assert!(matches!(failed, Err(RowsError::Conflict(_))));
        assert!(!rows.v3_store_schema_ready());
        assert!(!has_column(&store, "v3_candidates", "epoch").unwrap());

        store.prepare_store_schema().unwrap();
        assert!(rows.v3_store_schema_ready());
        assert!(has_column(&store, "v3_candidates", "epoch").unwrap());
    }

    #[test]
    fn a_ready_account_without_its_heads_table_does_not_get_an_empty_one() {
        for ready in [false, true] {
            let backend = Arc::new(crate::test_sqlite::Sqlite::new());
            let object = || {
                SqlRows::new(CountingSql::new(
                    Arc::clone(&backend),
                    RequestCounters::new(Arc::new(InstanceGauge::new("missing heads".into()))),
                ))
            };
            let rows = object();
            rows.prepare_publish_schema().unwrap();
            let store = SqlStore::existing(&rows);
            store
                .apply(&[Effect::Registers(Registers::default())])
                .unwrap();
            assert!(activate_claim_schema(&rows, 100).unwrap());
            store
                .exec(
                    "UPDATE v2_registers SET v3_ready=? WHERE id=1",
                    &[SqlParam::Integer(ready.into())],
                )
                .unwrap();
            store.exec("DROP TABLE v3_floors", &[]).unwrap();

            let restarted = object();
            assert!(activate_claim_schema(&restarted, 200).unwrap());
            assert_eq!(has_column(&store, "v3_floors", "head").unwrap(), !ready);
            assert_eq!(restarted.v3_store_schema_ready(), !ready);
        }
    }

    #[test]
    fn legacy_floor_schema_and_initial_cursor_roll_back_together() {
        let backend = Arc::new(crate::test_sqlite::Sqlite::new());
        let rows = SqlRows::new(CountingSql::new(
            Arc::clone(&backend),
            RequestCounters::new(Arc::new(InstanceGauge::new("legacy floors".into()))),
        ));
        rows.prepare_publish_schema().unwrap();
        let store = SqlStore::existing(&rows);
        store
            .apply(&[Effect::Registers(Registers::default())])
            .unwrap();

        *backend.fail_matching.lock().unwrap() = Some("INSERT INTO v3_floor_migration".into());
        assert!(activate_claim_schema(&rows, 100).is_err());
        let floor_tables = || {
            store
                .query::<serde::de::IgnoredAny>(
                    "SELECT name FROM sqlite_master WHERE name IN ('v3_entry_floors','v3_floor_migration')",
                    &[],
                )
                .unwrap()
                .len()
        };
        assert_eq!(floor_tables(), 0);

        *backend.fail_matching.lock().unwrap() = None;
        assert!(activate_claim_schema(&rows, 200).unwrap());
        assert_eq!(floor_tables(), 2);
        assert!(super::super::super::retention::floor_migration_pending(&rows).unwrap());
    }

    #[test]
    fn legacy_terminal_reservation_arms_pruning_on_first_activation_only() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("claim schema test".into()))),
        ));
        rows.prepare_publish_schema().unwrap();
        let store = SqlStore::existing(&rows);
        for statement in SCHEMA {
            store.exec(statement, &[]).unwrap();
        }
        let pub_id = [1; 16];
        let expires_at = 100;
        let prune_at = expires_at + 7 * 24 * 60 * 60 * 1_000;
        // The store advances the quota-audit sequence with every reservation
        // write, so the column must exist before this legacy row is written.
        // Activation keeps an existing column.
        store.exec(ADD_AUDIT_MUTATION_SEQ, &[]).unwrap();
        store
            .apply(&[
                Effect::Registers(Registers::default()),
                Effect::Reservation(Reservation {
                    pub_id,
                    device: [2; 16],
                    state: ReservationState::Expired,
                    expires_at,
                    unspent: 0,
                    sources: vec![],
                }),
            ])
            .unwrap();
        // The claim indexes and derived values are already upgraded, but the
        // old scheduler dropped its task when the last reservation expired.
        store.transaction(|| migrate(&store, 0)).unwrap();
        store
            .transaction(|| migrate_uncharged_bounds(&store))
            .unwrap();
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), None);

        assert!(activate_claim_schema(&rows, expires_at + 1).unwrap());
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at));
        let writes_after_upgrade = rows.counting().counters().snapshot().rows_written;
        assert!(activate_claim_schema(&rows, expires_at + 2).unwrap());
        assert_eq!(
            rows.counting().counters().snapshot().rows_written,
            writes_after_upgrade
        );

        settlement::expire_due(&rows, prune_at).unwrap();
        assert!(store.reservation(pub_id).unwrap().is_none());
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), None);
    }

    #[test]
    fn claim_schema_rolls_back_and_seeds_the_time_floor_only_once() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("claim schema test".into()))),
        ));
        assert!(!activate_claim_schema(&rows, 100).unwrap());
        rows.prepare_publish_schema().unwrap();
        let store = SqlStore::existing(&rows);
        for statement in SCHEMA {
            store.exec(statement, &[]).unwrap();
        }
        store
            .apply(&[Effect::Registers(Registers::default())])
            .unwrap();
        store
            .exec(
                "INSERT INTO v3_uncharged(chunk,bytes) VALUES(0,?)",
                &[blob(encode(&vec![([1u8; 16], 16u64)]))],
            )
            .unwrap();
        store
            .exec("INSERT INTO v3_uncharged(chunk,bytes) VALUES(1,x'00')", &[])
            .unwrap();

        assert!(activate_claim_schema(&rows, 100).is_err());
        assert!(!has_column(&store, "v3_uncharged", "min_deadline").unwrap());
        assert!(!has_column(&store, "v2_registers", "claim_expiry_high_water").unwrap());

        store
            .exec("DELETE FROM v3_uncharged WHERE chunk=1", &[])
            .unwrap();
        assert!(activate_claim_schema(&rows, 200).unwrap());
        assert!(activate_claim_schema(&rows, 300).unwrap());
        let actual = store
            .query::<serde_json::Value>(
                "SELECT uncharged_deadline,claim_expiry_high_water FROM v2_registers WHERE id=1",
                &[],
            )
            .unwrap();
        assert_eq!(actual[0]["uncharged_deadline"], 16 + UNCHARGED_RETAIN_MS);
        assert_eq!(
            actual[0]["claim_expiry_high_water"],
            200 + MAX_RESERVATION_MS
        );

        // An already upgraded account may still need the bounds migration.
        store.exec("DROP INDEX v3_uncharged_first_id", &[]).unwrap();
        store
            .exec("ALTER TABLE v3_uncharged DROP COLUMN first_id", &[])
            .unwrap();
        store
            .exec("INSERT INTO v3_uncharged(chunk,bytes) VALUES(1,x'00')", &[])
            .unwrap();
        assert!(activate_claim_schema(&rows, 400).is_err());
        assert!(!has_column(&store, "v3_uncharged", "first_id").unwrap());
        store
            .exec("DELETE FROM v3_uncharged WHERE chunk=1", &[])
            .unwrap();
        assert!(activate_claim_schema(&rows, 500).unwrap());
        assert!(activate_claim_schema(&rows, 600).unwrap());
        assert!(store.uncharged([1; 16]).unwrap());
        assert_eq!(
            store
                .query::<serde_json::Value>("SELECT claim_expiry_high_water FROM v2_registers", &[])
                .unwrap()[0]["claim_expiry_high_water"],
            200 + MAX_RESERVATION_MS
        );
    }
}
