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

pub(crate) fn lifecycle(
    _rows: &impl crate::account_do::rows_sql::AccountRows,
    _act: &engram_core::control::LifecycleAct,
) -> crate::account_do::rows_sql::R<Vec<crate::account_do::rows_sql::Effect>> {
    // Until the resumable wipe exists, refusing leaves the signed chain and
    // all backup data untouched. A registration must never imply a partial wipe.
    Err(crate::account_do::rows_sql::RowsError::Conflict(
        "control_record_invalid".into(),
    ))
}
