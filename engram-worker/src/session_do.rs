//! Row-backed SESSION Durable Object.

use crate::session_sql_state::{
    lease_status, process_session_request, SessionRequest, SessionRows, SqlSessionRows,
};
use worker::*;

#[durable_object]
pub struct EngramSessionDo {
    state: State,
    _env: Env,
}

impl DurableObject for EngramSessionDo {
    fn new(state: State, env: Env) -> Self {
        Self { state, _env: env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        if req.method() != Method::Post || !req.path().ends_with("/rows-op") {
            return Response::error("not found", 404);
        }
        let request = match req.json::<SessionRequest>().await {
            Ok(request) => request,
            Err(_) => return Response::error("malformed_session_request", 400),
        };
        let roots_device = match &request {
            SessionRequest::LeaseRead { device } => *device,
            _ => None,
        };
        let now = Date::now().as_millis();
        let sql = self.state.storage().sql();
        let transaction = self
            .state
            .storage()
            .transaction(move |_txn| async move {
                let mut rows = SqlSessionRows::new(&sql)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                let effects = process_session_request(&rows, request, now)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                rows.apply(&effects)
                    .map_err(|error| Error::RustError(error.to_string()))
            })
            .await;
        match transaction {
            Ok(()) => {
                let sql = self.state.storage().sql();
                let rows = SqlSessionRows::new(&sql)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                let status = lease_status(&rows, now, roots_device)
                    .map_err(|error| Error::RustError(error.to_string()))?;
                Response::from_json(&status)
            }
            Err(error) => Response::error(error.to_string(), 409),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_alarm().await?;
        Response::ok("no session row task due")
    }
}
