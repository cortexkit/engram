//! Row-backed SESSION Durable Object.

use crate::session_sql_state::{
    process_session_request, SessionRequest, SessionRows, SessionRowsError, SqlSessionRows,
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
        let now = Date::now().as_millis();
        let sql = self.state.storage().sql();
        let outcome = std::rc::Rc::new(std::cell::RefCell::new(None));
        let transaction_outcome = std::rc::Rc::clone(&outcome);
        let transaction = self
            .state
            .storage()
            .transaction(move |_txn| async move {
                let result = (|| {
                    let mut rows = SqlSessionRows::new(&sql)?;
                    let effects = process_session_request(&rows, request, now)?;
                    rows.apply(&effects)
                })();
                let refused = result.is_err();
                *transaction_outcome.borrow_mut() = Some(result);
                if refused {
                    Err(Error::RustError("session row transaction refused".into()))
                } else {
                    Ok(())
                }
            })
            .await;
        let result = outcome.borrow_mut().take().unwrap_or_else(|| {
            Err(SessionRowsError::Storage(
                transaction
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "session row transaction produced no outcome".into()),
            ))
        });
        match result {
            Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
            Err(SessionRowsError::NotFound(code)) => Response::error(code, 404),
            Err(SessionRowsError::Conflict(code)) => Response::error(code, 409),
            Err(SessionRowsError::Storage(message)) => Response::error(message, 500),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_alarm().await?;
        Response::ok("no session row task due")
    }
}
