// Mount the production SQL layer once so its embedded tests run once.
mod account_state;
#[path = "../../src/do_rows.rs"]
#[allow(dead_code)]
mod do_rows;
#[path = "../../src/rows_sql.rs"]
pub mod rows_sql;
mod sqlite;
use sqlite as test_sqlite;

mod shared_rows;
mod usage_metering;
