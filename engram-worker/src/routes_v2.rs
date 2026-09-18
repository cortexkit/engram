//! Cloud Plane v2 route surface behind the `EngramAccountDo::fetch` hook.
//!
//! This file is the seam between the rows-and-trait slice (which constructs
//! the counting `SqlRows` handle once per request and calls `dispatch`) and
//! the route slices that land behind it. State rows are read through the
//! wrapper; the raw SQL handle is passed only for one-time schema preparation.
//! `super` is `account_do`, which mounts this file with `#[path]`.

use super::*;
use rows_sql::AccountRows;
#[cfg(target_arch = "wasm32")]
use std::{cell::RefCell, rc::Rc};
use worker::{Method, Request, Response, Result};

#[path = "auth_routes.rs"]
mod auth_routes;
#[path = "lifecycle_routes.rs"]
mod lifecycle_routes;
#[path = "object_admission_routes.rs"]
mod object_admission_routes;
#[path = "purge_routes.rs"]
mod purge_routes;
#[path = "read_routes.rs"]
mod read_routes;
#[path = "reclamation_routes.rs"]
mod reclamation_routes;
#[path = "restore_routes.rs"]
mod restore_routes;
#[path = "roster_routes.rs"]
mod roster_routes;
#[path = "session_routes.rs"]
mod session_routes;
#[path = "sync_routes.rs"]
mod sync_routes;
#[path = "wrapper_row_routes.rs"]
mod wrapper_row_routes;

async fn apply_effects<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
) -> std::result::Result<(), rows_sql::RowsError> {
    #[cfg(target_arch = "wasm32")]
    {
        let outcome = Rc::new(RefCell::new(None));
        let transaction_outcome = Rc::clone(&outcome);
        let mut write_rows = rows.fork();
        let transaction = account_do
            .state
            .storage()
            .transaction(move |_txn| async move {
                let result = write_rows.apply(&effects);
                let refused = result.is_err();
                *transaction_outcome.borrow_mut() = Some(result);
                if refused {
                    Err(worker::Error::RustError("row effect batch refused".into()))
                } else {
                    Ok(())
                }
            })
            .await;
        let captured = outcome.borrow_mut().take();
        captured.unwrap_or_else(|| {
            Err(rows_sql::RowsError::Storage(
                transaction
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "row transaction produced no outcome".into()),
            ))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = account_do;
        let mut write_rows = rows.fork();
        write_rows.apply(&effects)
    }
}

async fn apply_session_claim<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    claim: rows_sql::ObjectRow,
    now: u64,
) -> std::result::Result<(), rows_sql::RowsError> {
    #[cfg(target_arch = "wasm32")]
    {
        let outcome = Rc::new(RefCell::new(None));
        let transaction_outcome = Rc::clone(&outcome);
        let mut write_rows = rows.fork();
        let transaction = account_do
            .state
            .storage()
            .transaction(move |_txn| async move {
                let result = rows_sql::session_claim(&write_rows, claim, now)
                    .and_then(|effects| write_rows.apply(&effects));
                let refused = result.is_err();
                *transaction_outcome.borrow_mut() = Some(result);
                if refused {
                    Err(worker::Error::RustError("session claim refused".into()))
                } else {
                    Ok(())
                }
            })
            .await;
        let captured = outcome.borrow_mut().take();
        captured.unwrap_or_else(|| {
            Err(rows_sql::RowsError::Storage(
                transaction
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "session claim transaction produced no outcome".into()),
            ))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = account_do;
        let mut write_rows = rows.fork();
        let effects = rows_sql::session_claim(&write_rows, claim, now)?;
        write_rows.apply(&effects)
    }
}

/// Dispatch v2 routes while keeping every state row read behind `CountingSql`.
pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    if let Err(error) = rows.prepare_publish_schema() {
        return Some(Response::error(
            format!("v2 row storage unavailable: {error}"),
            500,
        ));
    }
    if let Some(response) = auth_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = object_admission_routes::dispatch(req, rows).await {
        return Some(response);
    }
    if let Some(response) = lifecycle_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = roster_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = restore_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = session_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = purge_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = wrapper_row_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = read_routes::dispatch(req, rows) {
        return Some(response);
    }
    if let Some(response) = sync_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = reclamation_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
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
        let publication_uploads = match &request {
            rows_sql::PublishRequest::HeadCasBegin {
                pub_id,
                manifest_id,
                ..
            } => Some((*pub_id, vec![*manifest_id])),
            rows_sql::PublishRequest::HeadCasPage {
                pub_id, records, ..
            } => Some((
                *pub_id,
                records
                    .iter()
                    .filter_map(|record| match record {
                        engram_core::client_ops::PublicationRecord::Object(claim) => {
                            Some(claim.object_id)
                        }
                        _ => None,
                    })
                    .collect(),
            )),
            _ => None,
        };
        if let Some((pub_id, object_ids)) = publication_uploads {
            let ids = match rows_sql::IdSet::<{ rows_sql::PUBLISH_BATCH_CAP }>::new(object_ids) {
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
                let Some(binding) = pending.filter(|binding| binding.pub_id == pub_id) else {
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
        let now = rows.request_time();
        #[cfg(target_arch = "wasm32")]
        let result = {
            let outcome = Rc::new(RefCell::new(None));
            let transaction_outcome = Rc::clone(&outcome);
            let mut publish_rows = rows.fork();
            let transaction = account_do
                .state
                .storage()
                .transaction(move |_txn| async move {
                    let result = rows_sql::process_publish(&mut publish_rows, request, now);
                    let refused = result.is_err();
                    *transaction_outcome.borrow_mut() = Some(result);
                    if refused {
                        Err(worker::Error::RustError(
                            "publish effect batch refused".into(),
                        ))
                    } else {
                        Ok(())
                    }
                })
                .await;
            let captured = outcome.borrow_mut().take();
            captured.unwrap_or_else(|| {
                Err(rows_sql::RowsError::Storage(
                    transaction
                        .err()
                        .map(|error| error.to_string())
                        .unwrap_or_else(|| "publish transaction produced no outcome".into()),
                ))
            })
        };
        #[cfg(not(target_arch = "wasm32"))]
        let result = {
            let mut publish_rows = rows.fork();
            rows_sql::process_publish(&mut publish_rows, request, now)
        };
        return Some(match result {
            Ok(reply) => Response::from_json(&reply),
            Err(
                error @ (rows_sql::RowsError::CapacityExceeded { .. }
                | rows_sql::RowsError::InvalidInput(_)),
            ) => Response::error(error.to_string(), 400),
            Err(
                rows_sql::RowsError::NotFound(message) | rows_sql::RowsError::Conflict(message),
            ) => Response::error(message, 409),
            Err(rows_sql::RowsError::Unimplemented(method)) => {
                Response::error(format!("publish row read is not routed: {method}"), 500)
            }
            Err(rows_sql::RowsError::Storage(message)) => {
                Response::error(format!("publish storage failed: {message}"), 500)
            }
        });
    }
    if req.method() != Method::Get || !path.ends_with("/state") {
        return None;
    }
    let registers = match rows.registers() {
        Ok(registers) => registers,
        Err(error) => return Some(Response::error(error.to_string(), 500)),
    };
    let roster = match rows.roster() {
        Ok(roster) => roster,
        Err(error) => return Some(Response::error(error.to_string(), 500)),
    };
    let calling_device = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    let calling_head = match calling_device {
        Some(device) => match rows.head(&device) {
            Ok(head) => head.map(|head| {
                serde_json::json!({
                    "device": hex(&head.device),
                    "rank": head.rank,
                    "manifest_id": hex(&head.manifest_id),
                    "head_hash": hex(&head.head_hash),
                })
            }),
            Err(error) => return Some(Response::error(error.to_string(), 500)),
        },
        None => None,
    };
    let state_counts = match rows.read_state_counts() {
        Ok(Some(counts)) => counts,
        Ok(None) => return Some(Response::error("state_counts_unavailable", 500)),
        Err(error) => return Some(Response::error(error.to_string(), 500)),
    };
    let control_head = rows
        .control_head()
        .map(|head| hex(&head))
        .unwrap_or_default();
    let session_reseed_unacked = rows.session_reseed_unacked().unwrap_or(true);
    let payload = serde_json::json!({
        "account_generation": registers.account_generation,
        "used_bytes": registers.used_bytes,
        "quota_bytes": registers.quota_bytes,
        "current_rank": registers.current_rank,
        "purging": registers.purging,
        "retention_keep_generations": registers.retention_keep_generations,
        "retention_keep_days": registers.retention_keep_days,
        "control_head": control_head,
        "roster": roster.devices.iter().map(|device| hex(device)).collect::<Vec<_>>(),
        "calling_device_head": calling_head,
        "session_reseed_unacked": session_reseed_unacked,
        "pending_deletion": state_counts["pending_deletion"],
        "migration_pending_count": state_counts["migration_pending_count"],
    });
    Some(Response::from_json(&payload))
}
