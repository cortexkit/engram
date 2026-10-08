//! Bounded SQL cleanup after terminal usage has been acknowledged.
use super::*;

pub const WIPE_ROWS_PER_SLICE: usize = 256;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct WipeProgress {
    pub after_table: Option<String>,
    pub sql_done: bool,
}

#[derive(Deserialize)]
struct Table {
    name: String,
}

/// Delete at most one slice's row budget across a bounded schema-name page.
/// The caller commits this progress with the deletes in its storage transaction.
/// Tables are rowid tables; primary keys need not have the same shape or size.
pub fn wipe_sql_page<B: SqlBackend>(rows: &SqlRows<B>, progress: &mut WipeProgress) -> R<()> {
    if progress.sql_done {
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
    progress.sql_done = remaining > 0 && tables.len() < SCHEMA_PAGE_TABLES;
    Ok(())
}
