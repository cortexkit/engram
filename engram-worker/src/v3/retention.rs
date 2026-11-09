use super::routes::Route;
use crate::account_do::{
    rows_sql::{SqlBackend, SqlRows},
    EngramAccountDo,
};
use worker::{Request, Response, Result};

pub(crate) async fn handle<B: SqlBackend + 'static>(
    route: Route,
    _req: &mut Request,
    _rows: &SqlRows<B>,
    _account: &EngramAccountDo,
) -> Result<Response> {
    super::unimplemented(route.key().1)
}

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    task: super::routes::AlarmTask,
    _rows: &SqlRows<B>,
    _account: &EngramAccountDo,
    _now: u64,
) -> Result<Response> {
    super::unimplemented(&format!("{task:?}"))
}

/// Apply signed retention actions here. The caller verifies the signature and
/// control head before asking for these effects.
pub(crate) fn lifecycle(
    rows: &impl crate::account_do::rows_sql::AccountRows,
    act: &engram_core::control::LifecycleAct,
) -> crate::account_do::rows_sql::R<Vec<crate::account_do::rows_sql::Effect>> {
    use crate::account_do::rows_sql::{Effect, FloorRelease, RowsError, TaskKind, TaskRow};
    use engram_core::control::LifecycleAct;
    match act {
        LifecycleAct::RetentionPolicySet {
            keep_generations,
            keep_days,
        } => {
            if *keep_generations == 0 {
                return Err(RowsError::Conflict("keep_generations_zero".into()));
            }
            if *keep_days == Some(0) {
                return Err(RowsError::Conflict("keep_days_zero".into()));
            }
            let mut registers = rows.registers()?;
            registers.retention_keep_generations = *keep_generations;
            registers.retention_keep_days = *keep_days;
            Ok(vec![
                Effect::UpdateRegisters(registers),
                Effect::SetTask(TaskRow {
                    kind: TaskKind::Demotion,
                    cursor: None,
                    deadline: rows.request_time(),
                }),
            ])
        }
        LifecycleAct::ReleaseEntryFloors { floors } => Ok(floors
            .iter()
            .map(|floor| Effect::SetFloorRelease {
                dev: floor.device,
                entry: floor.entry,
                release: FloorRelease {
                    rank: floor.rank,
                    at: rows.request_time(),
                },
            })
            .collect()),
        _ => Err(RowsError::InvalidInput("lifecycle_record_expected".into())),
    }
}
