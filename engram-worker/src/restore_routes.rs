use super::*;
use crate::typed_error;
use rows_sql::{AccountRows, Effect, GenerationState, PinRow, RowsError};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(crate) enum RestoreRequest {
    #[serde(rename = "pin_set")]
    Set {
        pin_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        expires_at: u64,
    },
    #[serde(rename = "pin_renew")]
    Renew { pin_id: [u8; 16], expires_at: u64 },
    #[serde(rename = "pin_release")]
    Release { pin_id: [u8; 16] },
}

pub(crate) const MAX_PIN_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
pub(crate) const MAX_ACCOUNT_PINS: u64 = 64;

pub(crate) fn pin_deadline(now: u64, expires_at: u64) -> std::result::Result<(), RowsError> {
    crate::bounded_sql_integer(expires_at).map_err(|code| RowsError::InvalidInput(code.into()))?;
    if expires_at <= now {
        return Err(RowsError::InvalidInput("pin_expired".into()));
    }
    if expires_at - now > MAX_PIN_LIFETIME_MS {
        return Err(RowsError::InvalidInput("pin_deadline_too_far".into()));
    }
    Ok(())
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/restore") {
        return None;
    }
    let v3_ready = match crate::v3::retention::ready(rows) {
        Ok(ready) => ready,
        Err(error) => return Some(crate::internal_error("restore", &error)),
    };
    if v3_ready {
        return Some(
            crate::v3::retention::handle(crate::v3::routes::Route::PinSet, req, rows, account_do)
                .await,
        );
    }
    let caller = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    if caller.is_none() {
        return Some(typed_error(403, "device_token_required"));
    }
    let request = match req.json::<RestoreRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_restore_request")),
    };
    // A pin must never coexist with an executing delete of an object it
    // covers: the executor awaits R2 between its last check and the delete.
    // The admission check, the effects and their write run as ONE storage
    // transaction, so nothing can land between the check and the insert.
    // A set or renewed pin arms the expired-pin sweep for its expiry, so a pin
    // nobody releases is removed once it lapses.
    let sweep_at = match &request {
        RestoreRequest::Set { expires_at, .. } | RestoreRequest::Renew { expires_at, .. } => {
            Some(*expires_at)
        }
        RestoreRequest::Release { .. } => None,
    };
    let admitted = account_do
        .in_ownership_transaction(rows, move |page| {
            require_enrolled(&*page, &caller.expect("caller checked"))?;
            match &request {
                RestoreRequest::Set { device, rank, .. } => {
                    rows_sql::reclamation_tasks::pin_set_admission(page, device, *rank)?
                }
                RestoreRequest::Renew { pin_id, .. } => {
                    rows_sql::reclamation_tasks::pin_renew_admission(
                        page,
                        pin_id,
                        page.request_time(),
                    )?
                }
                RestoreRequest::Release { .. } => {}
            }
            let effects = restore_effects(&*page, request)?;
            page.apply(&effects)?;
            if let Some(deadline) = sweep_at {
                rows_sql::reclamation_tasks::arm_pin_sweep(page, deadline)?;
            }
            Ok(())
        })
        .await;
    Some(match admitted {
        Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
        Err(RowsError::Conflict(code)) => typed_error(409, &code),
        Err(RowsError::InvalidInput(code)) => typed_error(400, &code),
        Err(RowsError::NotFound(code)) => typed_error(404, &code),
        Err(error) => crate::internal_error("restore", &error),
    })
}

fn restore_effects(
    rows: &impl AccountRows,
    request: RestoreRequest,
) -> std::result::Result<Vec<Effect>, RowsError> {
    match request {
        RestoreRequest::Set {
            pin_id,
            device,
            rank,
            expires_at,
        } => {
            pin_deadline(rows.request_time(), expires_at)?;
            crate::bounded_sql_integer(rank)
                .map_err(|code| RowsError::InvalidInput(code.into()))?;
            let existing = rows.pin(&pin_id)?;
            if existing
                .as_ref()
                .is_none_or(|pin| pin.expires_at <= rows.request_time())
                && rows.pin_count()? >= MAX_ACCOUNT_PINS
            {
                return Err(RowsError::Conflict("pin_count_limit".into()));
            }
            let generation = rows
                .generation(&device, rank)?
                .ok_or_else(|| RowsError::NotFound("generation".into()))?;
            if matches!(generation.state, GenerationState::Deleting(_)) {
                return Err(RowsError::Conflict("generation_deleting".into()));
            }
            if let Some(existing) = existing {
                if existing.device != device || existing.rank != rank {
                    return Err(RowsError::Conflict("pin_bound_differently".into()));
                }
            }
            Ok(vec![Effect::InsertPin(PinRow {
                pin_id,
                device,
                rank,
                created_at: rows.request_time(),
                expires_at,
            })])
        }
        RestoreRequest::Renew { pin_id, expires_at } => {
            pin_deadline(rows.request_time(), expires_at)?;
            let mut pin = rows
                .pin(&pin_id)?
                .ok_or_else(|| RowsError::NotFound("pin".into()))?;
            // An expired pin protects nothing any more, so renewing it would
            // be a new pin in effect; it must be set (and admitted) as one.
            if pin.expires_at <= rows.request_time() {
                return Err(RowsError::Conflict("pin_expired_renew_refused".into()));
            }
            if expires_at <= pin.expires_at {
                return Err(RowsError::Conflict("pin_expiry_not_advanced".into()));
            }
            pin.expires_at = expires_at;
            Ok(vec![Effect::InsertPin(pin)])
        }
        RestoreRequest::Release { pin_id } => {
            rows.pin(&pin_id)?
                .ok_or_else(|| RowsError::NotFound("pin".into()))?;
            rows_sql::reclamation_tasks::pin_removal_effects(rows, &[pin_id], rows.request_time())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{AccountRows, Effect, GenerationRow, GenerationState, MemRows};
    use super::{restore_effects, RestoreRequest};

    #[test]
    fn pin_set_renew_release_round_trips_rows() {
        let mut rows = MemRows::new();
        rows.set_request_time(10);
        rows.apply(&[Effect::InsertGeneration(GenerationRow {
            device: [1; 16],
            rank: 1,
            manifest_id: [2; 16],
            commit_hash: [3; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 0,
            state: GenerationState::Retained,
            retire_after: None,
        })])
        .unwrap();
        let effects = restore_effects(
            &rows,
            RestoreRequest::Set {
                pin_id: [4; 16],
                device: [1; 16],
                rank: 1,
                expires_at: 20,
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        let effects = restore_effects(
            &rows,
            RestoreRequest::Renew {
                pin_id: [4; 16],
                expires_at: 30,
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.pin(&[4; 16]).unwrap().unwrap().expires_at, 30);
        let effects = restore_effects(&rows, RestoreRequest::Release { pin_id: [4; 16] }).unwrap();
        rows.apply(&effects).unwrap();
        assert!(rows.pin(&[4; 16]).unwrap().is_none());
    }

    #[test]
    fn renewing_an_expired_pin_is_refused() {
        let mut rows = MemRows::new();
        rows.set_request_time(10);
        rows.apply(&[
            Effect::InsertGeneration(GenerationRow {
                device: [1; 16],
                rank: 1,
                manifest_id: [2; 16],
                commit_hash: [3; 32],
                parent_manifest_id: None,
                published_at: 1,
                key_epoch: 0,
                state: GenerationState::Retained,
                retire_after: None,
            }),
            Effect::InsertPin(super::PinRow {
                pin_id: [4; 16],
                device: [1; 16],
                rank: 1,
                created_at: 1,
                expires_at: 10,
            }),
        ])
        .unwrap();
        assert_eq!(
            restore_effects(
                &rows,
                RestoreRequest::Renew {
                    pin_id: [4; 16],
                    expires_at: 50,
                },
            ),
            Err(super::RowsError::Conflict(
                "pin_expired_renew_refused".into()
            ))
        );
    }
}
