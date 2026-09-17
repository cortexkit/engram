//! Cloud Plane v2 route surface behind the `EngramAccountDo::fetch` hook.
//!
//! This file is the seam between the rows-and-trait slice (which constructs
//! the counting `SqlRows` handle once per request and calls `dispatch`) and
//! the route slices that land behind it. Routes here receive the wrapper as
//! their only storage handle; none may reach `sql_state` or raw storage.
//! `super` is `account_do`, which mounts this file with `#[path]`.

use super::*;
use worker::{Method, Request, Response, Result};

/// Dispatch hook for v2 routes: C13-1 serves /state through AccountRows;
/// C13-3 publishes the remaining route surface behind this seam.
pub async fn dispatch<B: rows_sql::SqlBackend>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    _account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    if req.method() == Method::Get && path.ends_with("/state") {
        let calling_device = req
            .headers()
            .get(crate::DEVICE_PSEUDONYM_HEADER)
            .ok()
            .flatten()
            .and_then(|value| hex_to_array::<16>(&value));

        match rows.read_account_state_view(calling_device) {
            Ok(payload) => Some(Response::from_json(&payload)),
            Err(e) => Some(Response::error(
                format!("read account state failed: {e}"),
                500,
            )),
        }
    } else {
        None
    }
}
