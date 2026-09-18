use super::*;
use rows_sql::{AccountRows, ObjectRow, RowsError};
use serde::Deserialize;
use worker::{Method, Request, RequestInit, Response, Result};

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum SessionRouteRequest {
    SessionClaimBatch {
        claim: ObjectRow,
    },
    LeaseAcquire {
        session_ref: [u8; 16],
        holder: [u8; 16],
        expires_at: u64,
    },
    LeaseRenew {
        session_ref: [u8; 16],
        holder: [u8; 16],
        term: u64,
        expires_at: u64,
    },
    LeaseRelease {
        session_ref: [u8; 16],
        holder: [u8; 16],
        term: u64,
    },
    TokenHeadCas {
        session_ref: [u8; 16],
        holder: [u8; 16],
        term: u64,
        expected_seq: Option<u64>,
        seq: u64,
        blob_b3: [u8; 32],
        header_hash: [u8; 32],
        outbox_payload: Vec<u8>,
    },
    SessionRootsAttest {
        session_ref: [u8; 16],
        device: [u8; 16],
        roots: Vec<[u8; 16]>,
    },
    OutboxAck {
        session_ref: [u8; 16],
        seq: u64,
    },
}

impl SessionRouteRequest {
    fn session_request(self) -> Option<([u8; 16], crate::session_sql_state::SessionRequest)> {
        use crate::session_sql_state::SessionRequest;
        match self {
            Self::SessionClaimBatch { .. } => None,
            Self::LeaseAcquire {
                session_ref,
                holder,
                expires_at,
            } => Some((
                session_ref,
                SessionRequest::LeaseAcquire { holder, expires_at },
            )),
            Self::LeaseRenew {
                session_ref,
                holder,
                term,
                expires_at,
            } => Some((
                session_ref,
                SessionRequest::LeaseRenew {
                    holder,
                    term,
                    expires_at,
                },
            )),
            Self::LeaseRelease {
                session_ref,
                holder,
                term,
            } => Some((session_ref, SessionRequest::LeaseRelease { holder, term })),
            Self::TokenHeadCas {
                session_ref,
                holder,
                term,
                expected_seq,
                seq,
                blob_b3,
                header_hash,
                outbox_payload,
            } => Some((
                session_ref,
                SessionRequest::TokenHeadCas {
                    holder,
                    term,
                    expected_seq,
                    seq,
                    blob_b3,
                    header_hash,
                    outbox_payload,
                },
            )),
            Self::SessionRootsAttest {
                session_ref,
                device,
                roots,
            } => Some((
                session_ref,
                SessionRequest::SessionRootsAttest { device, roots },
            )),
            Self::OutboxAck { session_ref, seq } => {
                Some((session_ref, SessionRequest::OutboxAck { seq }))
            }
        }
    }
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/session") {
        return None;
    }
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
    let request = match req.json::<SessionRouteRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_session_request")),
    };
    let request = match request {
        SessionRouteRequest::SessionClaimBatch { claim } => {
            return Some(
                match apply_session_claim(rows, account_do, claim, rows.request_time()).await {
                    Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
                    Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => {
                        typed_error(409, &code)
                    }
                    Err(error) => Response::error(error.to_string(), 500),
                },
            );
        }
        request => request,
    };

    let Some((session_ref, request)) = request.session_request() else {
        return Some(typed_error(400, "invalid_session_request"));
    };
    let path = req.path();
    let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
    let session_name = format!("{account}:{}", hex(&session_ref));
    let namespace = match account_do.env.durable_object("ENGRAM_SESSION") {
        Ok(namespace) => namespace,
        Err(error) => {
            return Some(Response::error(
                format!("session namespace unavailable: {error}"),
                500,
            ));
        }
    };
    let stub = match namespace
        .id_from_name(&session_name)
        .and_then(|id| id.get_stub())
    {
        Ok(stub) => stub,
        Err(error) => {
            return Some(Response::error(
                format!("session stub unavailable: {error}"),
                500,
            ));
        }
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let body = match serde_json::to_string(&request) {
        Ok(body) => body,
        Err(error) => return Some(Err(error.into())),
    };
    init.with_body(Some(body.into()));
    let forwarded = match Request::new_with_init("https://do/session/rows-op", &init) {
        Ok(request) => request,
        Err(error) => {
            return Some(Response::error(
                format!("session request construction failed: {error}"),
                500,
            ));
        }
    };
    Some(match stub.fetch_with_request(forwarded).await {
        Ok(response) => Ok(response),
        Err(error) => Response::error(format!("session authority failed: {error}"), 500),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}
