use super::*;
use crate::typed_error;
use engram_core::cloud::reclamation::{claim_delete, delete_generation, demote_entry};
use engram_core::cloud::reconstruction::{
    admit_reconstructed_payload, begin_reconstruction, reattest_with_restored_pin,
    reclaim_after_reconstruction, unfreeze_reconstruction, DeleteIntent, ReconstructionError,
    SurvivingPayload,
};
use rows_sql::{AccountRows, ObjectId, Pseudonym};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum ReclamationRequest {
    Demote {
        device: Pseudonym,
        rank: u64,
        entry: [u8; 16],
        #[serde(default, rename = "now_ms")]
        _ignored_now_ms: u64,
    },
    DeleteClaim {
        object_id: ObjectId,
        #[serde(default, rename = "now_ms")]
        _ignored_now_ms: u64,
    },
    DeleteExecute {
        token: engram_core::cloud::rows::DeleteToken,
        #[serde(default, rename = "now_ms")]
        _ignored_now_ms: u64,
    },
    GenerationDelete {
        device: Pseudonym,
        rank: u64,
    },
    ReconstructionBegin {
        account_generation: u64,
        episode_seq: u64,
        #[serde(default, rename = "required_devices")]
        _ignored_required_devices: Vec<Pseudonym>,
        payload: SurvivingPayload,
        #[serde(default, rename = "now_ms")]
        _ignored_now_ms: u64,
    },
    ReconstructionReattest {
        device: Pseudonym,
        rank: u64,
        entry: [u8; 16],
        object_id: ObjectId,
        pin_id: [u8; 16],
        #[serde(default, rename = "now_ms")]
        _ignored_now_ms: u64,
        expires_at: u64,
    },
    ReconstructionUnfreeze,
    ReconstructionReclaim {
        object_id: ObjectId,
        #[serde(default, rename = "now_ms")]
        _ignored_now_ms: u64,
    },
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/reclamation") {
        return None;
    }
    // Reclamation deletes R2 objects outright. The edge already refuses
    // account JWTs on this route; checking the device header here as well
    // (the edge sets it only from a verified worker token) keeps a future
    // edge routing change from turning it into a JWT-only deletion path, the
    // same second check restore and roster make.
    let caller = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    let Some(caller) = caller else {
        return Some(typed_error(403, "device_token_required"));
    };
    let request = match req.json::<ReclamationRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_reclamation_request")),
    };
    // Scheduler controls exist for runtime tests only and require the test binding.
    if scheduler_owned(&request)
        && account_do
            .env
            .var(rows_sql::TEST_ROW_COUNTERS_BINDING)
            .is_err()
    {
        return Some(typed_error(403, "reclamation_owned_by_scheduler"));
    }
    // Every decision uses the Durable Object's clock. A caller-supplied time
    // (the `now_ms` field, still accepted and ignored) could skip the grace
    // window.
    let now = rows.request_time();
    let effects = match request {
        ReclamationRequest::Demote {
            device,
            rank,
            entry,
            _ignored_now_ms: _,
        } => demote_entry(rows, device, rank, entry, now),
        ReclamationRequest::DeleteClaim {
            object_id,
            _ignored_now_ms: _,
        } => claim_delete(rows, object_id, now),
        ReclamationRequest::GenerationDelete { device, rank } => {
            delete_generation(rows, device, rank)
        }
        ReclamationRequest::ReconstructionBegin {
            account_generation,
            episode_seq,
            _ignored_required_devices: _,
            payload,
            _ignored_now_ms: _,
        } => {
            let account = req
                .path()
                .trim_matches('/')
                .split('/')
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let bucket = match account_do.env.bucket("ENGRAM_OBJECTS") {
                Ok(bucket) => bucket,
                Err(error) => return Some(Err(error)),
            };
            let intent_key = format!("{account}/retired/{account_generation}/{episode_seq}");
            rows.counting()
                .counters()
                .add_usage(rows_sql::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    ..Default::default()
                });
            let intent_object = match bucket.get(&intent_key).execute().await {
                Ok(Some(object)) => object,
                Ok(None) => return Some(typed_error(409, "delete_intent_missing")),
                Err(error) => return Some(Err(error)),
            };
            let intent_bytes = match intent_object.body() {
                Some(body) => match body.bytes().await {
                    Ok(bytes) => bytes,
                    Err(error) => return Some(Err(error)),
                },
                None => return Some(typed_error(409, "delete_intent_body_missing")),
            };
            let intent = match serde_json::from_slice::<DeleteIntent>(&intent_bytes) {
                Ok(intent) if intent.episode_seq == episode_seq => intent,
                _ => return Some(typed_error(409, "delete_intent_invalid")),
            };

            let payload_key = crate::objects::object_key(&account, &payload.object_id);
            rows.counting()
                .counters()
                .add_usage(rows_sql::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    ..Default::default()
                });
            let payload_object = match bucket.get(&payload_key).execute().await {
                Ok(Some(object)) => object,
                Ok(None) => return Some(typed_error(409, "inventory_payload_missing")),
                Err(error) => return Some(Err(error)),
            };
            let payload_bytes = match payload_object.body() {
                Some(body) => match body.bytes().await {
                    Ok(bytes) => bytes,
                    Err(error) => return Some(Err(error)),
                },
                None => return Some(typed_error(409, "inventory_payload_body_missing")),
            };
            if payload_bytes.len() as u64 != payload.wire_len
                || blake3::hash(&payload_bytes).as_bytes() != &payload.wire_b3
            {
                return Some(typed_error(409, "inventory_binding_mismatch"));
            }
            let mut effects = match begin_reconstruction(rows, now) {
                Ok(effects) => effects,
                Err(error) => return Some(reconstruction_error(error)),
            };
            match admit_reconstructed_payload(rows, payload, Some(&intent), now) {
                Ok(admit) => {
                    effects.extend(admit);
                    Ok(effects)
                }
                Err(error) => return Some(reconstruction_error(error)),
            }
        }
        ReclamationRequest::ReconstructionReattest {
            device,
            rank,
            entry,
            object_id,
            pin_id,
            _ignored_now_ms: _,
            expires_at,
        } => {
            if let Err(error) = restore_routes::pin_deadline(now, expires_at) {
                return Some(index_refusal(error));
            }
            if rows.pin(&pin_id).ok().flatten().is_none() {
                match rows.pin_count() {
                    Ok(count) if count >= restore_routes::MAX_ACCOUNT_PINS => {
                        return Some(typed_error(409, "pin_count_limit"))
                    }
                    Err(error) => {
                        return Some(crate::internal_error("reconstruction pin count", &error))
                    }
                    _ => {}
                }
            }
            reattest_with_restored_pin(
                rows,
                req.headers()
                    .get(crate::DEVICE_PSEUDONYM_HEADER)
                    .ok()
                    .flatten()
                    .and_then(|value| hex_to_array::<16>(&value))
                    .expect("device header checked above"),
                device,
                rank,
                entry,
                object_id,
                pin_id,
                now,
                expires_at,
            )
            .map_err(reconstruction_rows_error)
        }
        ReclamationRequest::ReconstructionUnfreeze => {
            unfreeze_reconstruction(rows).map_err(reconstruction_rows_error)
        }
        ReclamationRequest::ReconstructionReclaim {
            object_id,
            _ignored_now_ms: _,
        } => reclaim_after_reconstruction(rows, object_id, now).map_err(reconstruction_rows_error),
        ReclamationRequest::DeleteExecute {
            token,
            _ignored_now_ms: _,
        } => {
            // The same executor the alarm runs: re-validation right before each
            // R2 delete and a confirm computed afresh after the awaits, so no
            // register snapshot taken before the awaits is written back.
            use rows_sql::reclamation_tasks::{execute_delete_token, TokenOutcome};
            let account = req
                .path()
                .trim_matches('/')
                .split('/')
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let io = match DoDeleteIo::new(account_do, rows.counting().counters().clone()) {
                Ok(io) => io,
                Err(error) => return Some(crate::internal_error("reclamation", &error)),
            };
            return Some(
                match execute_delete_token(&io, rows, &account, token, now).await {
                    Ok(TokenOutcome::Deleted) => {
                        Response::from_json(&serde_json::json!({"applied": true}))
                    }
                    Ok(TokenOutcome::Waiting) => typed_error(409, "edge_upload_window_open"),
                    Ok(TokenOutcome::Frozen) => typed_error(409, "reclamation_frozen"),
                    Ok(TokenOutcome::Voided(_)) => typed_error(409, "delete_token_mismatch"),
                    Ok(TokenOutcome::NotConfirmed) => typed_error(409, "delete_token_mismatch"),
                    Ok(TokenOutcome::ConfirmRefused(code)) => typed_error(409, &code),
                    Err(rows_sql::RowsError::Conflict(code)) => typed_error(409, &code),
                    Err(error) => crate::internal_error("reclamation", &error),
                },
            );
        }
    };
    let effects = match effects {
        Ok(effects) => effects,
        Err(rows_sql::RowsError::Conflict(code)) => return Some(typed_error(409, &code)),
        Err(rows_sql::RowsError::InvalidInput(code)) => return Some(typed_error(400, &code)),
        Err(rows_sql::RowsError::NotFound(code)) => return Some(typed_error(404, &code)),
        Err(error) => return Some(crate::internal_error("reclamation", &error)),
    };
    let delete_token = effects.iter().find_map(|effect| match effect {
        rows_sql::Effect::InsertDelete(row) => Some(row.token.clone()),
        _ => None,
    });
    Some(
        match account_do
            .in_ownership_transaction(rows, move |page| {
                require_enrolled(&*page, &caller)?;
                page.apply(&effects)
            })
            .await
        {
            Ok(()) => Response::from_json(
                &serde_json::json!({"applied":true, "delete_token":delete_token}),
            ),
            Err(error) => index_refusal(error),
        },
    )
}

fn index_refusal(error: rows_sql::RowsError) -> Result<Response> {
    match error {
        rows_sql::RowsError::InvalidInput(code) => typed_error(400, &code),
        rows_sql::RowsError::Conflict(code) => typed_error(409, &code),
        rows_sql::RowsError::NotFound(code) => typed_error(404, &code),
        error => crate::internal_error("reclamation", &error),
    }
}

#[cfg(test)]
fn prepare_delete_execute(
    rows: &impl AccountRows,
    token: &engram_core::cloud::rows::DeleteToken,
    now_ms: u64,
) -> rows_sql::R<Vec<rows_sql::Effect>> {
    engram_core::cloud::reclamation::confirm_delete(rows, token, now_ms)
}

fn reconstruction_rows_error(error: ReconstructionError) -> rows_sql::RowsError {
    match error {
        ReconstructionError::Rows(error) => error,
        ReconstructionError::IntentBindingMismatch => {
            rows_sql::RowsError::Conflict("intent_binding_mismatch".into())
        }
        ReconstructionError::ReclamationFrozen => {
            rows_sql::RowsError::Conflict("reclamation_frozen".into())
        }
        ReconstructionError::RestoredPin => rows_sql::RowsError::Conflict("restored_pin".into()),
        ReconstructionError::ReattestationIncomplete => {
            rows_sql::RowsError::Conflict("reattestation_incomplete".into())
        }
        ReconstructionError::UnknownObject => {
            rows_sql::RowsError::Conflict("unknown_object".into())
        }
    }
}

fn reconstruction_error(error: ReconstructionError) -> Result<Response> {
    let error = reconstruction_rows_error(error);
    match error {
        rows_sql::RowsError::Conflict(code) => typed_error(409, &code),
        other => crate::internal_error("reclamation", &other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::rows::{Effect, MemRows, ObjectRow, ObjectState, Registers};

    #[test]
    fn delete_execute_route_refuses_stale_and_reused_episode_tokens() {
        const G: u64 = engram_core::cloud::reclamation::RECLAMATION_GRACE_MS;
        let object_id = [7; 16];
        let mut rows = MemRows::new();
        rows.apply(&[
            Effect::UpdateRegisters(Registers {
                delete_episode_seq: 3,
                used_bytes: 10,
                quota_bytes: 100,
                ..Registers::default()
            }),
            Effect::InsertObject(ObjectRow {
                object_id,
                object_type: engram_core::envelope::ObjectType::Chunk as u8,
                state: ObjectState::DeletePending,
                wire_len: 10,
                wire_b3: [8; 32],
                upload_seq: 0,
                refcount: 0,
                unreferenced_since: Some(1),
                session_provenance: None,
                claim_expiry: None,
            }),
        ])
        .unwrap();
        let claim = claim_delete(&rows, object_id, G + 2).unwrap();
        let token = claim
            .iter()
            .find_map(|effect| match effect {
                Effect::InsertDelete(row) => Some(row.token.clone()),
                _ => None,
            })
            .unwrap();
        rows.apply(&claim).unwrap();

        let mut stale = token.clone();
        stale.episode_seq = stale.episode_seq.saturating_add(1);
        assert_eq!(
            prepare_delete_execute(&rows, &stale, G + 3),
            Err(rows_sql::RowsError::Conflict(
                "delete_token_mismatch".into()
            ))
        );
        let confirmed = prepare_delete_execute(&rows, &token, G + 3).unwrap();
        rows.apply(&confirmed).unwrap();
        assert!(matches!(
            prepare_delete_execute(&rows, &token, G + 4),
            Err(rows_sql::RowsError::Conflict(_))
        ));
    }
}

fn scheduler_owned(request: &ReclamationRequest) -> bool {
    // These operations are admitted only when the test-only
    // TEST_ROW_COUNTERS binding is configured, which production never sets.
    // Rebuilding a lost account object is disabled in production until the
    // rebuild can tell which surviving objects sessions still need.
    matches!(
        request,
        ReclamationRequest::Demote { .. }
            | ReclamationRequest::DeleteClaim { .. }
            | ReclamationRequest::DeleteExecute { .. }
            | ReclamationRequest::GenerationDelete { .. }
            | ReclamationRequest::ReconstructionBegin { .. }
            | ReclamationRequest::ReconstructionReattest { .. }
            | ReclamationRequest::ReconstructionUnfreeze
            | ReclamationRequest::ReconstructionReclaim { .. }
    )
}

#[cfg(test)]
mod authorization_tests {
    #[test]
    fn reconstruction_begin_is_scheduler_owned() {
        let request = serde_json::from_value(serde_json::json!({
            "operation": "reconstruction_begin", "account_generation": 1, "episode_seq": 1,
            "required_devices": [], "payload": {"object_id": ([1;16]), "object_type": 1,
                "wire_len": 100, "wire_b3": ([2;32])},
        }))
        .unwrap();
        assert!(super::scheduler_owned(&request));
    }

    #[test]
    fn reconstruction_reattest_is_scheduler_owned() {
        let request = serde_json::from_value(serde_json::json!({
            "operation": "reconstruction_reattest", "device": ([1;16]), "rank": 1,
            "entry": ([2;16]), "object_id": ([3;16]), "pin_id": ([4;16]), "expires_at": 1000,
        }))
        .unwrap();
        assert!(super::scheduler_owned(&request));
    }
}
