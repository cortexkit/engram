//! Bounded SQL cleanup after terminal usage has been acknowledged.
use super::*;

pub const WIPE_ROWS_PER_SLICE: usize = 256;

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
        let tables = &progress.v3_tables;
        if let Some(table) = tables.get(progress.v3_table) {
            if empty_page(rows, table, WIPE_ROWS_PER_SLICE)? < WIPE_ROWS_PER_SLICE {
                progress.v3_table += 1;
            }
        }
        progress.sql_done = progress.v3_table == tables.len();
        return Ok(());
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
    Ok(())
}

/// Bounded deletion works for composite-key WITHOUT ROWID tables as well as
/// legacy rowid tables. Table names come from the caller's explicit inventory.
pub(crate) fn empty_page<B: SqlBackend>(rows: &SqlRows<B>, table: &str, limit: usize) -> R<usize> {
    let exists = rows
        .counting()
        .query_typed::<serde_json::Value>(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            &[table.into()],
        )
        .map_err(RowsError::Storage)?;
    if exists.is_empty() {
        return Ok(0);
    }
    #[derive(Deserialize)]
    struct Column {
        name: String,
        pk: i64,
    }
    let mut columns = rows
        .counting()
        .query_typed::<Column>(&format!("PRAGMA table_info(\"{table}\")"), &[])
        .map_err(RowsError::Storage)?;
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
