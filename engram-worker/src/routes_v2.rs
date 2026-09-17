//! Cloud Plane v2 route surface behind the `EngramAccountDo::fetch` hook.
//!
//! This file is the seam between the rows-and-trait slice (which constructs
//! the counting `SqlRows` handle once per request and calls `dispatch`) and
//! the route slices that land behind it. State rows are read through the
//! wrapper; the raw SQL handle is passed only for one-time schema preparation.
//! `super` is `account_do`, which mounts this file with `#[path]`.

use super::*;
use rows_sql::AccountRows;
use worker::{Method, Request, Response, Result};

/// Dispatch v2 routes while keeping every state row read behind `CountingSql`.
pub async fn dispatch<B: rows_sql::SqlBackend>(
    req: &mut Request,
    rows: &mut rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    if req.method() == Method::Post && path.ends_with("/publish") {
        if let Err(error) = rows.prepare_publish_schema() {
            return Some(Response::error(
                format!("publish storage unavailable: {error}"),
                500,
            ));
        }
        let envelope = match req.json::<rows_sql::PublishEnvelope>().await {
            Ok(envelope) => envelope,
            Err(_) => return Some(Response::error("malformed publish request", 400)),
        };
        let control_head = match rows.control_head() {
            Ok(control_head) => control_head,
            Err(error) => return Some(Response::error(error.to_string(), 500)),
        };
        if control_head != envelope.control_head {
            return Some(Response::error("control_head_mismatch", 409));
        }
        let request = envelope.request;
        if let rows_sql::PublishRequest::HeadCasPage { pub_id, object_ids } = &request {
            let ids =
                match rows_sql::IdSet::<{ rows_sql::PUBLISH_BATCH_CAP }>::new(object_ids.clone()) {
                    Ok(ids) => ids,
                    Err(error) => return Some(Response::error(error.to_string(), 400)),
                };
            let objects = match rows.objects(&ids) {
                Ok(objects) => objects,
                Err(error) => return Some(Response::error(error.to_string(), 500)),
            };
            let pending = match rows.pending_bindings(&ids) {
                Ok(pending) => pending,
                Err(error) => return Some(Response::error(error.to_string(), 500)),
            };
            let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
            for ((object_id, object), pending) in ids.iter().zip(objects).zip(pending) {
                let Some(object) = object else {
                    return Some(Response::error("upload_unverified", 409));
                };
                if object.state == rows_sql::ObjectState::Live {
                    continue;
                }
                let Some(binding) = pending.filter(|binding| binding.pub_id == *pub_id) else {
                    return Some(Response::error("upload_unverified", 409));
                };
                match crate::objects::publication_head_matches(
                    &account_do.env,
                    account,
                    object_id,
                    binding.object_type,
                    binding.wire_len,
                    &binding.wire_b3,
                )
                .await
                {
                    Ok(true) => {}
                    Ok(false) => return Some(Response::error("upload_unverified", 409)),
                    Err(error) => return Some(Err(error)),
                }
            }
        }
        let now = Date::now().as_millis();
        return Some(match rows_sql::process_publish(rows, request, now) {
            Ok(reply) => Response::from_json(&reply),
            Err(
                error @ (rows_sql::RowsError::CapacityExceeded { .. }
                | rows_sql::RowsError::InvalidInput(_)),
            ) => Response::error(error.to_string(), 400),
            Err(
                rows_sql::RowsError::NotFound(message) | rows_sql::RowsError::Conflict(message),
            ) => Response::error(message, 409),
            Err(rows_sql::RowsError::Storage(message)) => {
                Response::error(format!("publish storage failed: {message}"), 500)
            }
        });
    }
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
