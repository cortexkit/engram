//! Shared real SQLite adapter for the SQL-layer suites.
use super::rows_sql::{SqlBackend, SqlParam};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub struct Sqlite {
    pub connection: Mutex<rusqlite::Connection>,
    pub executed: Mutex<Vec<String>>,
    pub fail_matching: Mutex<Option<String>>,
    pub fail_refund_reads: bool,
    pub query_vm_steps: AtomicU64,
    pub query_fullscan_steps: AtomicU64,
}
impl Default for Sqlite {
    fn default() -> Self {
        Self::new()
    }
}
impl Sqlite {
    pub fn new() -> Self {
        Self {
            connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
            executed: Mutex::new(Vec::new()),
            fail_matching: Mutex::new(None),
            fail_refund_reads: false,
            query_vm_steps: AtomicU64::new(0),
            query_fullscan_steps: AtomicU64::new(0),
        }
    }
}
fn sql_value(value: &SqlParam) -> rusqlite::types::Value {
    match value {
        SqlParam::Integer(v) => (*v).into(),
        SqlParam::Text(v) => v.clone().into(),
        SqlParam::Blob(v) => v.clone().into(),
        SqlParam::Boolean(v) => i64::from(*v).into(),
        SqlParam::Null => rusqlite::types::Value::Null,
    }
}
impl SqlBackend for Sqlite {
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        self.executed.lock().unwrap().push(sql.to_owned());
        if self
            .fail_matching
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|needle| sql.contains(needle))
        {
            return Err(format!("forced failure for `{sql}`"));
        }
        let connection = self.connection.lock().unwrap();
        let before = connection.total_changes();
        let changed = connection
            .execute(
                sql,
                rusqlite::params_from_iter(params.iter().map(sql_value)),
            )
            .map(|n| n as u64)
            .map_err(|e| e.to_string())?;
        // SQLite leaves `changes()` at the previous row-changing statement's
        // count after a schema statement such as `CREATE TABLE IF NOT EXISTS`
        // or `DROP TRIGGER IF EXISTS`. The Durable Object runtime reports zero
        // rows written for those, so report zero when this statement changed
        // no row.
        Ok(if connection.total_changes() == before {
            0
        } else {
            changed
        })
    }
    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        if self.fail_refund_reads
            && sql.starts_with("SELECT object_id FROM v2_refunded_objects WHERE")
        {
            return Err("injected refund read failure".into());
        }
        let connection = self.connection.lock().unwrap();
        let mut statement = connection.prepare(sql).map_err(|e| e.to_string())?;
        let names = statement
            .column_names()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let rows = statement
            .query_map(
                rusqlite::params_from_iter(params.iter().map(sql_value)),
                |row| {
                    let mut object = serde_json::Map::new();
                    for (i, name) in names.iter().enumerate() {
                        use rusqlite::types::ValueRef::*;
                        let value = match row.get_ref(i)? {
                            Null => serde_json::Value::Null,
                            Integer(v) => v.into(),
                            Real(v) => serde_json::json!(v),
                            Text(v) => String::from_utf8_lossy(v).into_owned().into(),
                            Blob(v) => serde_json::json!(v),
                        };
                        object.insert(name.clone(), value);
                    }
                    Ok(serde_json::to_vec(&object).unwrap())
                },
            )
            .map_err(|e| e.to_string())?;
        let result = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
        // Result-row counts alone miss SQLite work hidden inside EXISTS or
        // compound queries. Include VM work and full-scan cursor advances.
        self.query_vm_steps.fetch_add(
            statement.get_status(rusqlite::StatementStatus::VmStep) as u64,
            Ordering::Relaxed,
        );
        self.query_fullscan_steps.fetch_add(
            statement.get_status(rusqlite::StatementStatus::FullscanStep) as u64,
            Ordering::Relaxed,
        );
        result
    }
    fn query_typed<T: for<'de> serde::Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        let raw = self.query_rows(sql, params)?;
        let count = raw.len();
        Ok((
            raw.iter()
                .map(|row| serde_json::from_slice(row).map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?,
            count,
        ))
    }
}
