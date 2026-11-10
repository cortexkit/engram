//! Bounded SQL cleanup after terminal usage has been acknowledged.
use super::*;

pub const WIPE_ROWS_PER_SLICE: usize = 256;

// Account purge erases every v3 family, unlike BackupWipe's kept v2 families.
// These tables are WITHOUT ROWID and must use primary-key deletion pages.
pub(crate) const V3_TABLES: &[&str] = &[
    "v3_abandoned",
    "v3_candidates",
    "v3_claim_batches",
    "v3_containers",
    "v3_deletion_batches",
    "v3_device_leases",
    "v3_floors",
    "v3_generations",
    "v3_index_sets",
    "v3_open_batches",
    "v3_pin_events",
    "v3_reservations",
    "v3_session_headers",
    "v3_session_index_chunks",
    "v3_session_indexes",
    "v3_set_chunks",
    "v3_staging",
    "v3_sweep",
    "v3_uncharged",
];

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct WipeProgress {
    pub after_table: Option<String>,
    pub sql_done: bool,
    #[serde(default)]
    pub v2_done: bool,
    #[serde(default)]
    pub v3_table: usize,
    #[serde(default)]
    pub v3_tables: Vec<String>,
}

#[derive(Deserialize)]
struct Table {
    name: String,
}

/// Delete at most one slice's row budget across a bounded schema-name page.
/// The caller commits this progress with the deletes in its storage transaction.
/// The explicit v3 inventory uses primary-key pages for WITHOUT ROWID tables.
pub fn wipe_sql_page<B: SqlBackend>(rows: &SqlRows<B>, progress: &mut WipeProgress) -> R<()> {
    if progress.sql_done {
        return Ok(());
    }
    if progress.v2_done {
        return wipe_v3_page(rows, progress, WIPE_ROWS_PER_SLICE);
    }
    rows.counting()
        .exec_direct("DROP TRIGGER IF EXISTS v2_usage_origin_kept", &[])
        .map_err(RowsError::Storage)?;
    rows.counting()
        .exec_direct("DROP TRIGGER IF EXISTS v2_usage_product_origin_kept", &[])
        .map_err(RowsError::Storage)?;
    const SCHEMA_PAGE_TABLES: usize = 64;
    let tables = rows.counting().query_typed::<Table>(
        "SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,3)='v2_' AND name>? ORDER BY name LIMIT ?",
        &[SqlParam::Text(progress.after_table.clone().unwrap_or_default()), SqlParam::Integer(SCHEMA_PAGE_TABLES as i64)],
    ).map_err(RowsError::Storage)?;
    let mut remaining = WIPE_ROWS_PER_SLICE;
    for table in &tables {
        if remaining == 0 {
            break;
        }
        let name = table.name.replace('"', "\"\"");
        let deleted = rows
            .counting()
            .exec_direct(
                &format!(
                    "DELETE FROM \"{name}\" WHERE rowid IN (SELECT rowid FROM \"{name}\" LIMIT ?)"
                ),
                &[SqlParam::Integer(remaining as i64)],
            )
            .map_err(RowsError::Storage)? as usize;
        if deleted < remaining {
            // A short page is positive evidence that this table is empty.
            progress.after_table = Some(table.name.clone());
        }
        remaining = remaining.saturating_sub(deleted);
    }
    progress.v2_done = remaining > 0 && tables.len() < SCHEMA_PAGE_TABLES;
    if progress.v2_done {
        wipe_v3_page(rows, progress, remaining)?;
    }
    Ok(())
}

fn wipe_v3_page<B: SqlBackend>(
    rows: &SqlRows<B>,
    progress: &mut WipeProgress,
    mut remaining: usize,
) -> R<()> {
    progress.v3_tables = V3_TABLES.iter().map(|name| (*name).to_owned()).collect();
    // Skip empty or absent tables within the same purge-wipe alarm invocation
    // instead of scheduling another invocation for each table. Cap metadata
    // work as well as the total rows erased.
    for _ in 0..64 {
        let Some(table) = progress.v3_tables.get(progress.v3_table) else {
            break;
        };
        if remaining == 0 {
            break;
        }
        let deleted = empty_page(rows, table, remaining)?;
        if deleted < remaining {
            progress.v3_table += 1;
        }
        remaining = remaining.saturating_sub(deleted);
    }
    progress.sql_done = progress.v3_table == progress.v3_tables.len();
    Ok(())
}

/// Bounded deletion works for composite-key WITHOUT ROWID tables as well as
/// legacy rowid tables. Table names come from the caller's explicit inventory.
pub(crate) fn empty_page<B: SqlBackend>(rows: &SqlRows<B>, table: &str, limit: usize) -> R<usize> {
    #[derive(Deserialize)]
    struct Column {
        name: String,
        pk: i64,
    }
    let mut columns = rows
        .counting()
        .query_typed::<Column>(&format!("PRAGMA table_info(\"{table}\")"), &[])
        .map_err(RowsError::Storage)?;
    if columns.is_empty() {
        return Ok(0);
    }
    columns.retain(|c| c.pk > 0);
    columns.sort_by_key(|c| c.pk);
    let keys = if columns.is_empty() {
        "rowid".into()
    } else {
        columns
            .iter()
            .map(|c| format!("\"{}\"", c.name.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",")
    };
    rows.counting().exec_direct(&format!("DELETE FROM \"{table}\" WHERE ({keys}) IN (SELECT {keys} FROM \"{table}\" LIMIT ?)"),&[SqlParam::Integer(limit as i64)]).map(|n|n as usize).map_err(RowsError::Storage)
}
