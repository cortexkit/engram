//! Row-backed SESSION Durable Object.

use crate::account_do::rows_sql::SqlBackend;
use crate::session_sql_state::{
    lease_status, process_session_request, SessionRequest, SessionRows, SessionRowsError,
    SqlSessionRows,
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
        #[cfg(target_arch = "wasm32")]
        let backend = std::sync::Arc::new(self.state.storage().sql());
        #[cfg(not(target_arch = "wasm32"))]
        let backend = std::sync::Arc::new(crate::account_do::rows_sql::MockSqlBackend::new());
        let result = self
            .apply_request(std::sync::Arc::clone(&backend), request, now)
            .await
            .and_then(|()| SqlSessionRows::new(backend))
            .and_then(|rows| lease_status(&rows, now, roots_device));
        match result {
            Ok(status) => Response::from_json(&status),
            Err(error) => Response::error(error.to_string(), 409),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_alarm().await?;
        Response::ok("no session row task due")
    }
}

impl EngramSessionDo {
    /// Decide and write one request inside a single storage transaction.
    /// A request writes several fact rows (a token CAS sets the head and adds
    /// an outbox row), so they must commit together or not at all.
    async fn apply_request<B: SqlBackend + 'static>(
        &self,
        backend: std::sync::Arc<B>,
        request: SessionRequest,
        now: u64,
    ) -> std::result::Result<(), SessionRowsError> {
        let work = move || {
            let mut rows = SqlSessionRows::new(backend)?;
            let effects = process_session_request(&rows, request, now)?;
            rows.apply(&effects)
        };
        #[cfg(target_arch = "wasm32")]
        {
            let outcome = std::rc::Rc::new(std::cell::RefCell::new(None));
            let captured = std::rc::Rc::clone(&outcome);
            let transaction = self
                .state
                .storage()
                .transaction(move |_txn| async move {
                    let result = work();
                    let refused = result.is_err();
                    *captured.borrow_mut() = Some(result);
                    if refused {
                        // Returning an error rolls back every row written so far.
                        Err(Error::RustError("session request refused".into()))
                    } else {
                        Ok(())
                    }
                })
                .await;
            let result = outcome.borrow_mut().take();
            match (result, transaction) {
                (Some(Err(error)), _) => Err(error),
                (Some(Ok(())), Ok(())) => Ok(()),
                (Some(Ok(())), Err(error)) | (None, Err(error)) => {
                    Err(SessionRowsError::Storage(error.to_string()))
                }
                (None, Ok(())) => Err(SessionRowsError::Storage(
                    "session transaction did not run".into(),
                )),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = &self.state;
            work()
        }
    }
}
