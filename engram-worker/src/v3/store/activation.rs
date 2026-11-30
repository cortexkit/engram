//! The claim index and deadline migration runs before account dispatch.
use super::*;
use crate::rows_sql::{RowsError, R};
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
];

/// Returns false for an unenrolled DO: a challenge or failed enrollment must
/// not create account state. Signed genesis initializes the schema separately.
pub(crate) fn activate_claim_schema<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    if rows.account_wipe_state()?.is_none() {
        return Ok(false);
    }
    let floor = now.saturating_add(MAX_RESERVATION_MS.max(SESSION_CLAIM_TTL_MS));
    prepare_claim_schema(rows, floor)?;
    Ok(true)
}

/// A new incarnation cannot have outstanding receipts. On re-enrollment,
/// the preceding purge must finish its late-upload drain before genesis.
pub(crate) fn prepare_genesis_claim_schema<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    prepare_claim_schema(rows, 0)
}

fn prepare_claim_schema<B: SqlBackend>(rows: &SqlRows<B>, floor: u64) -> R<()> {
    let store = SqlStore::existing(rows);
    let storage = |error: Refusal| RowsError::Storage(format!("claim schema: {}", error.code()));
    // The high-water column is installed with its seed in the same transaction
    // as the backfills, so it also marks a completed migration across restarts.
    if has_column(&store, "v2_registers", "claim_expiry_high_water").map_err(storage)? {
        return Ok(());
    }
    store
        .transaction(|| migrate(&store, floor))
        .map_err(storage)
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
    for (name, target) in INDEXES {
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
        let min = decode::<Vec<(Id, u64)>>(&chunk.bytes)?
            .into_iter()
            .map(|(_, at)| at.saturating_add(UNCHARGED_RETAIN_MS))
            .min()
            .map(number)
            .transpose()?
            .unwrap_or(SqlParam::Null);
        store.exec(
            "UPDATE v3_uncharged SET min_deadline=? WHERE chunk=?",
            &[min, chunk.chunk.into()],
        )?;
        after = chunk.chunk;
    }
    store.exec(
        "UPDATE v2_registers SET uncharged_deadline=(SELECT MIN(min_deadline) FROM v3_uncharged) WHERE id=1",
        &[],
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
    use std::sync::Arc;

    #[test]
    fn claim_schema_rolls_back_and_seeds_the_time_floor_only_once() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("claim schema test".into()))),
        ));
        assert!(!activate_claim_schema(&rows, 100).unwrap());
        let store = SqlStore::new(&rows).unwrap();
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
    }
}
