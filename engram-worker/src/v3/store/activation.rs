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
    (
        "v3_claim_batches_state_domain_owner",
        "v3_claim_batches(state,domain,owner)",
    ),
    ("v3_uncharged_min_deadline", "v3_uncharged(min_deadline)"),
    ("v3_uncharged_first_id", "v3_uncharged(first_id)"),
];

/// Returns false for an unenrolled DO: a challenge or failed enrollment must
/// not create account state. Signed genesis initializes the schema separately.
pub(crate) fn activate_claim_schema<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    if rows.account_wipe_state()?.is_none() {
        return Ok(false);
    }
    let floor = now.saturating_add(MAX_RESERVATION_MS.max(SESSION_CLAIM_TTL_MS));
    prepare_claim_schema(rows, floor, now)?;
    Ok(true)
}

/// A new incarnation cannot have outstanding receipts. On re-enrollment,
/// the preceding purge must finish its late-upload drain before genesis.
pub(crate) fn prepare_genesis_claim_schema<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    prepare_claim_schema(rows, 0, 0)
}

fn prepare_claim_schema<B: SqlBackend>(rows: &SqlRows<B>, floor: u64, now: u64) -> R<()> {
    let store = SqlStore::existing(rows);
    let storage = |error: Refusal| RowsError::Storage(format!("claim schema: {}", error.code()));
    // The high-water column is installed with its seed in the same transaction
    // as the backfills, so it also marks a completed migration across restarts.
    if !has_column(&store, "v2_registers", "claim_expiry_high_water").map_err(storage)? {
        store
            .transaction(|| migrate(&store, floor))
            .map_err(storage)?;
    }
    // Accounts can already have the deadline migration but still have dense
    // pages with no indexed bounds. Commit the bounds and their marker together.
    if !has_column(&store, "v3_uncharged", "first_id").map_err(storage)? {
        store
            .transaction(|| migrate_uncharged_bounds(&store))
            .map_err(storage)?;
    }
    // The previous scheduler could leave an idle account with terminal rows
    // but no expiry task. Commit its deadline and the migration marker together.
    if !has_column(&store, "v2_registers", "reservation_prune_seeded").map_err(storage)? {
        rows.atomic(|| {
            settlement::seed_reservation_pruning(rows, now)?;
            store
                .exec(
                    "ALTER TABLE v2_registers ADD COLUMN reservation_prune_seeded INTEGER NOT NULL DEFAULT 1",
                    &[],
                )
                .map_err(storage)
        })?;
    }
    if store
        .query::<serde::de::IgnoredAny>(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name='v3_pin_events_unscoped'",
            &[],
        )
        .map_err(storage)?
        .is_empty()
    {
        // The last index also marks the atomic installation on later activations.
        store.transaction(|| {
            for sql in [
                "CREATE INDEX IF NOT EXISTS v3_generations_state_key ON v3_generations(state,device,rank)",
                "CREATE INDEX IF NOT EXISTS v3_pin_events_generation ON v3_pin_events(device,rank,event_seq)",
                "CREATE INDEX IF NOT EXISTS v3_pin_events_unscoped ON v3_pin_events(event_seq) WHERE device IS NULL OR rank IS NULL",
            ] {
                store.exec(sql, &[])?;
            }
            Ok(())
        }).map_err(storage)?;
    }
    Ok(())
}

fn has_column<B: SqlBackend>(store: &SqlStore<'_, B>, table: &str, column: &str) -> Result<bool> {
    Ok(!store
        .query::<serde::de::IgnoredAny>(
            "SELECT 1 FROM pragma_table_info(?) WHERE name=?",
            &[table.into(), column.into()],
        )?
        .is_empty())
}

fn migrate<B: SqlBackend>(store: &SqlStore<'_, B>, floor: u64) -> Result<()> {
    // Deploy the backfill and the writers that maintain these derived values
    // together. The claim membership and deadlines are authoritative only with those writers.
    for statement in SCHEMA {
        store.exec(statement, &[])?;
    }
    if !has_column(store, "v3_uncharged", "min_deadline")? {
        store.exec(
            "ALTER TABLE v3_uncharged ADD COLUMN min_deadline INTEGER",
            &[],
        )?;
    }
    if !has_column(store, "v2_registers", "uncharged_deadline")? {
        store.exec(
            "ALTER TABLE v2_registers ADD COLUMN uncharged_deadline INTEGER",
            &[],
        )?;
    }
    for (name, target) in INDEXES
        .iter()
        .filter(|(name, _)| *name != "v3_uncharged_first_id")
    {
        store.exec(
            &format!("CREATE INDEX IF NOT EXISTS {name} ON {target}"),
            &[],
        )?;
    }
    backfill_open_claims(store)?;
    backfill_uncharged(store)?;
    store.exec(
        "ALTER TABLE v2_registers ADD COLUMN claim_expiry_high_water INTEGER NOT NULL DEFAULT 0",
        &[],
    )?;
    store.exec(
        "UPDATE v2_registers SET claim_expiry_high_water=MAX(?,COALESCE((SELECT MAX(expires_at) FROM v3_claim_batches),0)) WHERE id=1",
        &[number(floor)?],
    )
}

fn backfill_open_claims<B: SqlBackend>(store: &SqlStore<'_, B>) -> Result<()> {
    store.exec("DELETE FROM v3_open_claims", &[])?;
    store.visit_records(
        "(SELECT state,domain,owner,seq_key,claims AS payload FROM v3_claim_batches)",
        &[
            ("domain", KeyColumn::Number),
            ("owner", KeyColumn::BlobA),
            ("seq_key", KeyColumn::BlobB),
        ],
        "state IN (0,2)",
        &[],
        |payload| {
            let batch: Batch = store.decode_record(payload)?;
            for claims in batch.claims.chunks(SQL_BIND_PARAM_CAP) {
                let args: Vec<_> = claims.iter().map(|claim| blob(claim.object_id)).collect();
                let slots = vec!["(?)"; args.len()].join(",");
                store.exec(
                    &format!("INSERT INTO v3_open_claims(object_id) VALUES {slots} ON CONFLICT(object_id) DO NOTHING"),
                    &args,
                )?;
            }
            Ok(())
        },
    )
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
    store.exec("ALTER TABLE v3_uncharged ADD COLUMN first_id BLOB", &[])?;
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
    let (name, target) = INDEXES
        .iter()
        .find(|(name, _)| *name == "v3_uncharged_first_id")
        .ok_or(Refusal::SetCorrupt)?;
    store.exec(&format!("CREATE UNIQUE INDEX {name} ON {target}"), &[])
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
        store.exec("DROP TABLE v3_open_claims", &[]).unwrap();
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
        assert!(store.exec("DELETE FROM v3_open_claims", &[]).is_err());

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
