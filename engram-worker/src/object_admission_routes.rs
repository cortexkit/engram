use super::*;
use rows_sql::{AccountRows, IdSet, ObjectState, ReservationState};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutAdmissionRequest {
    account_generation: u64,
    object_id: [u8; 16],
    pub_id: Option<[u8; 16]>,
    object_type: u8,
    bytes: u64,
    wire_b3: [u8; 32],
    session_ref: Option<[u8; 16]>,
    claim_seq: Option<u64>,
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/put-admit") {
        return None;
    }
    Some(serve(req, rows).await)
}

async fn serve<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
) -> Result<Response> {
    let request = match req.json::<PutAdmissionRequest>().await {
        Ok(request) => request,
        Err(_) => return typed_error(400, "malformed_put_receipt"),
    };
    if rows.registers().map_err(row_error)?.account_generation != request.account_generation {
        return typed_error(409, "account_generation_mismatch");
    }
    let object = match rows.object(&request.object_id).map_err(row_error)? {
        Some(object) => object,
        None => return typed_error(409, "upload_unverified"),
    };
    if object.object_type != request.object_type
        || object.wire_len != request.bytes
        || object.wire_b3 != request.wire_b3
    {
        return typed_error(409, "object_id_bound_differently");
    }
    if object.state == ObjectState::Live {
        return Response::from_json(&serde_json::json!({"ok": "already_live"}));
    }
    if object.state != ObjectState::Claimed {
        return typed_error(409, "upload_unverified");
    }

    match (request.pub_id, request.session_ref, request.claim_seq) {
        (Some(pub_id), None, None) => {
            let binding = rows
                .pending_bindings(&IdSet::new(vec![request.object_id]).map_err(row_error)?)
                .map_err(row_error)?
                .pop()
                .flatten();
            if binding
                .as_ref()
                .is_none_or(|binding| binding.pub_id != pub_id)
            {
                return typed_error(409, "publication_receipt_mismatch");
            }
            let reservation = rows.reservation(&pub_id).map_err(row_error)?;
            if reservation.as_ref().is_none_or(|row| {
                row.state != ReservationState::Open
                    || rows.request_time().saturating_add(180_000) > row.expires_at
            }) {
                return typed_error(409, "reservation_expired");
            }
        }
        (None, Some(session_ref), Some(claim_seq)) => {
            if object.session_provenance.as_ref().is_none_or(|provenance| {
                provenance.session_ref != session_ref || provenance.claim_seq != claim_seq
            }) {
                return typed_error(409, "session_receipt_mismatch");
            }
            if object
                .claim_expiry
                .is_none_or(|expiry| rows.request_time().saturating_add(180_000) > expiry)
            {
                return typed_error(409, "claim_expired");
            }
        }
        _ => return typed_error(400, "upload_receipt_authority_mismatch"),
    }
    Response::from_json(&serde_json::json!({"ok": "claimed"}))
}

fn row_error(error: rows_sql::RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}
