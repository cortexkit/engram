use super::routes::{AlarmTask, SweepPhase};
use crate::account_do::{
    rows_sql::{SqlBackend, SqlRows},
    EngramAccountDo,
};
use worker::{Response, Result};

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    _task: AlarmTask,
    _rows: &SqlRows<B>,
    _account: &EngramAccountDo,
    _now: u64,
) -> Result<Response> {
    run_phase(SweepPhase::Mark, _rows, _account, _now).await
}

pub(crate) async fn run_phase<B: SqlBackend + 'static>(
    phase: SweepPhase,
    _rows: &SqlRows<B>,
    _account: &EngramAccountDo,
    _now: u64,
) -> Result<Response> {
    super::unimplemented(&format!("Sweep::{phase:?}"))
}

/// The scheduler implementation will select a durable task here. Registration
/// alone must not start a destructive background job on an existing account.
pub(crate) fn due_task<B: SqlBackend>(_rows: &SqlRows<B>, _now: u64) -> Option<AlarmTask> {
    None
}
