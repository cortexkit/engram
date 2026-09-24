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
#[path = "purge_routes.rs"]
mod purge_routes;
#[path = "read_routes.rs"]
mod read_routes;
#[path = "reclamation_routes.rs"]
mod reclamation_routes;
#[path = "recovery_routes.rs"]
mod recovery_routes;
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
    apply_effects_and_bindings(rows, account_do, effects, None).await
}

/// Apply a control-chain append's effects and replace the roster key
/// bindings with the chain's new projection, in one storage transaction, so
/// the Worker never holds a roster whose keys disagree with its chain.
async fn apply_control_append<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
    bindings: Vec<rows_sql::RosterKeyBinding>,
) -> std::result::Result<(), rows_sql::RowsError> {
    apply_effects_and_bindings(rows, account_do, effects, Some(bindings)).await
}

async fn apply_effects_and_bindings<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
    bindings: Option<Vec<rows_sql::RosterKeyBinding>>,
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
                let result = write_rows.apply(&effects).and_then(|()| match &bindings {
                    Some(bindings) => write_rows.replace_roster_bindings(bindings),
                    None => Ok(()),
                });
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
        write_rows.apply(&effects)?;
        match &bindings {
            Some(bindings) => write_rows.replace_roster_bindings(bindings),
            None => Ok(()),
        }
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

fn publish_response<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    account_id: [u8; 16],
    request: Option<&rows_sql::PublishRequest>,
    reply: rows_sql::PublishReply,
) -> Result<Response> {
    use engram_core::client_ops::{
        publish_claims_digest, ClaimClassification, ClaimReceipt, PublishRouteReply,
        ReservationToken,
    };

    match (request, reply) {
        (
            Some(rows_sql::PublishRequest::Reserve { pub_id, .. }),
            rows_sql::PublishReply::Reserved,
        ) => {
            let reservation = rows
                .reservation(pub_id)
                .map_err(|error| Error::RustError(error.to_string()))?
                .ok_or_else(|| Error::RustError("reserved publication row is missing".into()))?;
            let generation = rows
                .registers()
                .map_err(|error| Error::RustError(error.to_string()))?
                .account_generation;
            let token = ReservationToken::sign(
                &crate::receipt_key(&account_do.env)?,
                account_id,
                generation,
                *pub_id,
                reservation.expires_at,
            );
            Response::from_json(&PublishRouteReply::Reserved {
                reservation_token: token,
            })
        }
        (
            Some(rows_sql::PublishRequest::ClaimBatch {
                pub_id,
                batch_seq,
                claims,
            }),
            rows_sql::PublishReply::Claimed { classifications },
        ) => {
            let reservation = rows
                .reservation(pub_id)
                .map_err(|error| Error::RustError(error.to_string()))?
                .ok_or_else(|| Error::RustError("claimed reservation row is missing".into()))?;
            let generation = rows
                .registers()
                .map_err(|error| Error::RustError(error.to_string()))?
                .account_generation;
            let key = crate::receipt_key(&account_do.env)?;
            let reservation_token = ReservationToken::sign(
                &key,
                account_id,
                generation,
                *pub_id,
                reservation.expires_at,
            );
            let receipt = ClaimReceipt::sign(
                &key,
                engram_core::client_ops::ReceiptDomain::Publish,
                account_id,
                generation,
                reservation_token.digest(),
                *batch_seq,
                publish_claims_digest(claims),
                reservation.expires_at,
            );
            Response::from_json(&PublishRouteReply::Claimed {
                classifications: classifications
                    .into_iter()
                    .map(|classification| ClaimClassification {
                        object_id: classification.object_id,
                        upload: classification.upload,
                    })
                    .collect(),
                claim_receipt: receipt,
            })
        }
        (_, rows_sql::PublishReply::HeadCasBegun) => {
            Response::from_json(&PublishRouteReply::HeadCasBegun)
        }
        (_, rows_sql::PublishReply::HeadCasPageReady { next_cursor }) => {
            Response::from_json(&PublishRouteReply::HeadCasPageReady { next_cursor })
        }
        (_, rows_sql::PublishReply::HeadCasCommitted) => {
            Response::from_json(&PublishRouteReply::HeadCasCommitted)
        }
        (_, rows_sql::PublishReply::JournalAppended) => {
            Response::from_json(&PublishRouteReply::JournalAppended)
        }
        _ => Response::error("publish response did not match request", 500),
    }
}

/// Dispatch v2 routes while keeping every state row read behind `CountingSql`.
/// Give a failed v2 route an error a reader can act on.
///
/// The runtime renders an unhandled `Err` as the body "INTERNAL SERVER ERROR",
/// which names neither the route nor the reason. A client logging that -- and
/// the operator reading the client's log -- learns only that something failed
/// somewhere on a plane with a dozen routes. Chasing one such 500 on the publish
/// path cost an afternoon with no way in from outside, because the one tool that
/// shows worker exceptions needs a network path that was itself unavailable.
///
/// The strings are ours: route names and our own error text, never caller data.
fn named(route: &str, response: Result<Response>) -> Result<Response> {
    match response {
        Ok(response) => Ok(response),
        Err(error) => Response::error(format!("v2 {route} route failed: {error}"), 500),
    }
}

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
        return Some(named("auth", response));
    }
    if let Some(response) = lifecycle_routes::dispatch(req, rows, account_do).await {
        return Some(named("lifecycle", response));
    }
    if let Some(response) = roster_routes::dispatch(req, rows, account_do).await {
        return Some(named("roster", response));
    }
    if let Some(response) = recovery_routes::dispatch(req, rows, account_do).await {
        return Some(named("recovery", response));
    }
    if let Some(response) = restore_routes::dispatch(req, rows, account_do).await {
        return Some(named("restore", response));
    }
    if let Some(response) = session_routes::dispatch(req, rows, account_do).await {
        return Some(named("session", response));
    }
    if let Some(response) = purge_routes::dispatch(req, rows, account_do).await {
        return Some(named("purge", response));
    }
    if let Some(response) = wrapper_row_routes::dispatch(req, rows, account_do).await {
        return Some(named("wrapper_row", response));
    }
    if let Some(response) = read_routes::dispatch(req, rows) {
        return Some(named("read", response));
    }
    if let Some(response) = sync_routes::dispatch(req, rows, account_do).await {
        return Some(named("sync", response));
    }
    if let Some(response) = reclamation_routes::dispatch(req, rows, account_do).await {
        return Some(named("reclamation", response));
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
        // Only the Reserve and ClaimBatch replies read the request back (to sign
        // their tokens), so only those are kept. Cloning every request would
        // also copy a HeadCasBegin declaration: tens of megabytes of records at
        // production scale, held for the whole commit inside a memory-limited
        // Durable Object.
        let receipt_request = matches!(
            request,
            rows_sql::PublishRequest::Reserve { .. } | rows_sql::PublishRequest::ClaimBatch { .. }
        )
        .then(|| request.clone());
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
            Ok(reply) => {
                let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
                let Some(account_id) = hex_to_array::<16>(account) else {
                    return Some(Response::error("malformed account id", 400));
                };
                publish_response(
                    rows,
                    account_do,
                    account_id,
                    receipt_request.as_ref(),
                    reply,
                )
            }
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
    let reclamation_tasks = match rows_sql::reclamation_tasks::task_summary(rows) {
        Ok(tasks) => tasks,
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
        // Per-state object count and bytes from maintained counters: the
        // reclamation backlog an operator watches drain.
        "object_states": state_counts["object_states"],
        "refunded_uploads": state_counts["refunded_uploads"],
        "reclamation_tasks": reclamation_tasks,
        "migration_pending_count": state_counts["migration_pending_count"],
    });
    Some(Response::from_json(&payload))
}
