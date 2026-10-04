use super::*;
use rows_sql::{AccountRows, Effect, WrapperRow};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[derive(Debug, Deserialize)]
struct WrapperBindRequest {
    locator: [u8; 32],
    wire_b3: [u8; 32],
    wire_len: u64,
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/wrapper-bind") {
        return None;
    }
    let request = match req.json::<WrapperBindRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_wrapper_binding")),
    };
    match rows.wrapper(&request.locator) {
        Ok(Some(row)) if row.wire_b3 == request.wire_b3 && row.wire_len == request.wire_len => {
            return Some(Response::from_json(&serde_json::json!({"ok":"exists"})));
        }
        Ok(Some(_)) => return Some(typed_error(409, "wrapper_locator_bound_differently")),
        Ok(None) => {}
        Err(error) => return Some(crate::internal_error("wrapper_row", &error)),
    }
    let row = WrapperRow {
        locator: request.locator,
        wire_b3: request.wire_b3,
        wire_len: request.wire_len,
    };
    Some(
        match apply_effects(rows, account_do, vec![Effect::UpsertWrapper(row)]).await {
            Ok(()) => Response::from_json(&serde_json::json!({"ok":"bound"})),
            Err(error) => crate::internal_error("wrapper_row", &error),
        },
    )
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code":code}))?.with_status(status))
}
