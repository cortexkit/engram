use super::*;
use engram_core::cloud::reclamation::{
    claim_delete, confirm_delete, delete_generation, demote_entry,
};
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
        now_ms: u64,
    },
    DeleteClaim {
        object_id: ObjectId,
        now_ms: u64,
    },
    DeleteExecute {
        token: engram_core::cloud::rows::DeleteToken,
        now_ms: u64,
    },
    GenerationDelete {
        device: Pseudonym,
        rank: u64,
    },
    ReconstructionBegin {
        account_generation: u64,
        episode_seq: u64,
        required_devices: Vec<Pseudonym>,
        payload: SurvivingPayload,
        now_ms: u64,
    },
    ReconstructionReattest {
        device: Pseudonym,
        rank: u64,
        entry: [u8; 16],
        object_id: ObjectId,
        pin_id: [u8; 16],
        now_ms: u64,
        expires_at: u64,
    },
    ReconstructionUnfreeze,
    ReconstructionReclaim {
        object_id: ObjectId,
        now_ms: u64,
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
    if req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value))
        .is_none()
    {
        return Some(typed_error(403, "device_token_required"));
    }
    if let Err(error) = rows.prepare_publish_schema() {
        return Some(Response::error(
            format!("reclamation storage unavailable: {error}"),
            500,
        ));
    }
    let request = match req.json::<ReclamationRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_reclamation_request")),
    };
    let effects = match request {
        ReclamationRequest::Demote {
            device,
            rank,
            entry,
            now_ms,
        } => demote_entry(rows, device, rank, entry, now_ms),
        ReclamationRequest::DeleteClaim { object_id, now_ms } => {
            claim_delete(rows, object_id, now_ms)
        }
        ReclamationRequest::GenerationDelete { device, rank } => {
            delete_generation(rows, device, rank)
        }
        ReclamationRequest::ReconstructionBegin {
            account_generation,
            episode_seq,
            required_devices,
            payload,
            now_ms,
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
            let mut effects = match begin_reconstruction(required_devices, now_ms) {
                Ok(effects) => effects,
                Err(error) => return Some(reconstruction_error(error)),
            };
            match admit_reconstructed_payload(rows, payload, Some(&intent), now_ms) {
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
            now_ms,
            expires_at,
        } => reattest_with_restored_pin(
            rows, device, rank, entry, object_id, pin_id, now_ms, expires_at,
        )
        .map_err(reconstruction_rows_error),
        ReclamationRequest::ReconstructionUnfreeze => {
            unfreeze_reconstruction(rows).map_err(reconstruction_rows_error)
        }
        ReclamationRequest::ReconstructionReclaim { object_id, now_ms } => {
            reclaim_after_reconstruction(rows, object_id, now_ms).map_err(reconstruction_rows_error)
        }
        ReclamationRequest::DeleteExecute { token, now_ms } => {
            let effects = match prepare_delete_execute(rows, &token, now_ms) {
                Ok(effects) => effects,
                Err(rows_sql::RowsError::Conflict(code)) => return Some(typed_error(409, &code)),
                Err(error) => return Some(typed_error(409, &error.to_string())),
            };
            let object_id = token.object_id;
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
            let key = crate::objects::object_key(&account, &object_id);
            if let Err(error) = bucket.delete(&key).await {
                return Some(Err(error));
            }
            match bucket.head(&key).await {
                Ok(None) => Ok(effects),
                Ok(Some(_)) => return Some(typed_error(409, "r2_delete_not_confirmed")),
                Err(error) => return Some(Err(error)),
            }
        }
    };
    let effects = match effects {
        Ok(effects) => effects,
        Err(rows_sql::RowsError::Conflict(code)) => return Some(typed_error(409, &code)),
        Err(error) => return Some(typed_error(409, &error.to_string())),
    };
    let delete_token = effects.iter().find_map(|effect| match effect {
        rows_sql::Effect::InsertDelete(row) => Some(row.token.clone()),
        _ => None,
    });
    Some(match apply_effects(rows, account_do, effects).await {
        Ok(()) => {
            Response::from_json(&serde_json::json!({"applied":true, "delete_token":delete_token}))
        }
        Err(error) => Response::error(error.to_string(), 500),
    })
}

fn prepare_delete_execute(
    rows: &impl AccountRows,
    token: &engram_core::cloud::rows::DeleteToken,
    now_ms: u64,
) -> rows_sql::R<Vec<rows_sql::Effect>> {
    confirm_delete(rows, token, now_ms)
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code":code}))?.with_status(status))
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
        other => Response::error(other.to_string(), 500),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::rows::{Effect, MemRows, ObjectRow, ObjectState, Registers};

    #[test]
    fn delete_execute_route_refuses_stale_and_reused_episode_tokens() {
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
        let claim = claim_delete(&rows, object_id, 2).unwrap();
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
            prepare_delete_execute(&rows, &stale, 3),
            Err(rows_sql::RowsError::Conflict(
                "delete_token_mismatch".into()
            ))
        );
        let confirmed = prepare_delete_execute(&rows, &token, 3).unwrap();
        rows.apply(&confirmed).unwrap();
        assert!(matches!(
            prepare_delete_execute(&rows, &token, 4),
            Err(rows_sql::RowsError::Conflict(_))
        ));
    }
}
