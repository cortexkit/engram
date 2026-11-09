use super::routes::Route;
use crate::account_do::{
    rows_sql::{SqlBackend, SqlRows},
    EngramAccountDo,
};
use worker::{Request, Response, Result};

pub(crate) async fn put_object(
    _req: Request,
    _env: &worker::Env,
    _object_id: &str,
) -> Result<Response> {
    super::unimplemented("object_put")
}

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
