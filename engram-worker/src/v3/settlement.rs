use crate::account_do::{
    rows_sql::{SqlBackend, SqlRows},
    EngramAccountDo,
};
use worker::{Response, Result};

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    task: super::routes::AlarmTask,
    _rows: &SqlRows<B>,
    _account: &EngramAccountDo,
    _now: u64,
) -> Result<Response> {
    super::unimplemented(&format!("{task:?}"))
}
