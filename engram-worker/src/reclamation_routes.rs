use super::*;
use engram_core::cloud::reclamation::{
    claim_delete, confirm_delete, delete_generation, demote_entry,
};
use rows_sql::{ObjectId, Pseudonym};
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
        object_id: ObjectId,
        now_ms: u64,
    },
    GenerationDelete {
        device: Pseudonym,
        rank: u64,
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
        ReclamationRequest::DeleteExecute { object_id, now_ms } => {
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
                Ok(None) => confirm_delete(rows, object_id, now_ms),
                Ok(Some(_)) => return Some(typed_error(409, "r2_delete_not_confirmed")),
                Err(error) => return Some(Err(error)),
            }
        }
    };
    let effects = match effects {
        Ok(effects) => effects,
        Err(error) => return Some(typed_error(409, &error.to_string())),
    };
    Some(match apply_effects(rows, account_do, effects).await {
        Ok(()) => Response::from_json(&serde_json::json!({"applied":true})),
        Err(error) => Response::error(error.to_string(), 500),
    })
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code":code}))?.with_status(status))
}
