//! Cloud Plane v2 route surface behind the `EngramAccountDo::fetch` hook.
//!
//! This file is the seam between the rows-and-trait slice (which constructs
//! the counting `SqlRows` handle once per request and calls `dispatch`) and
//! the route slices that land behind it. State rows are read through the
//! wrapper; the raw SQL handle is passed only for one-time schema preparation.
//! `super` is `account_do`, which mounts this file with `#[path]`.

use super::*;
use worker::{Method, Request, Response, Result};

/// Dispatch v2 routes while keeping every state row read behind `CountingSql`.
pub async fn dispatch<B: rows_sql::SqlBackend>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    if req.method() != Method::Get || !path.ends_with("/state") {
        return None;
    }
    if account_do.rebuilding() {
        return Some(account_do.rebuilding_response());
    }

    let calling_device = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    let sql = account_do.state.storage().sql();

    match sql_state::read_account_state_with(&sql, rows.counting()) {
        Ok(view) if view.reseed_inventory_pending => {
            account_do.cache.mark_reconstructing();
            let _ = account_do.state.storage().set_alarm(1000i64).await;
            Some(account_do.rebuilding_response())
        }
        Ok(view) => {
            let payload = account_state_payload(&view, calling_device);
            Some(Response::from_json(&payload))
        }
        Err(error) => Some(Response::error(
            format!("read account state failed: {error}"),
            500,
        )),
    }
}
