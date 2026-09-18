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
        acquire_id: [u8; 16],
        holder: [u8; 16],
        expires_at: u64,
        force: bool,
    },
    LeaseRead {
        session_ref: [u8; 16],
        #[serde(default)]
        device: Option<[u8; 16]>,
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
        object_id: [u8; 16],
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
                acquire_id,
                holder,
                expires_at,
                force,
            } => Some((
                session_ref,
                SessionRequest::LeaseAcquire {
                    acquire_id,
                    holder,
                    expires_at,
                    force,
                },
            )),
            Self::LeaseRead {
                session_ref,
                device,
            } => Some((session_ref, SessionRequest::LeaseRead { device })),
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
                object_id,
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
                    object_id,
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
            let account = req
                .path()
                .trim_matches('/')
                .split('/')
                .nth(1)
                .and_then(hex_to_array::<16>);
            let receipt_input = account
                .zip(claim.session_provenance.clone())
                .zip(claim.claim_expiry)
                .and_then(|((account_id, provenance), expires_at)| {
                    engram_core::envelope::ObjectType::from_u8(claim.object_type).map(
                        |object_type| {
                            let publish_claim = engram_core::client_ops::PublishClaim {
                                object_id: claim.object_id,
                                object_type: object_type as u8,
                                wire_len: claim.wire_len,
                                wire_b3: claim.wire_b3,
                            };
                            (account_id, provenance, expires_at, publish_claim)
                        },
                    )
                });
            let Some((account_id, provenance, expires_at, publish_claim)) = receipt_input else {
                return Some(typed_error(400, "session_claim_binding_invalid"));
            };
            return Some(
                match apply_session_claim(rows, account_do, claim, rows.request_time()).await {
                    Ok(()) => {
                        let generation = match rows.registers() {
                            Ok(registers) => registers.account_generation,
                            Err(error) => return Some(Response::error(error.to_string(), 500)),
                        };
                        let mut digest_input = Vec::with_capacity(48);
                        digest_input.extend_from_slice(b"engram/v2/session-receipt");
                        digest_input.extend_from_slice(&provenance.session_ref);
                        digest_input.extend_from_slice(&provenance.claim_seq.to_be_bytes());
                        let session_digest = *blake3::hash(&digest_input).as_bytes();
                        let claims = [publish_claim];
                        let receipt_key = match crate::receipt_key(&account_do.env) {
                            Ok(key) => key,
                            Err(error) => return Some(Err(error)),
                        };
                        let receipt = engram_core::client_ops::ClaimReceipt::sign(
                            &receipt_key,
                            engram_core::client_ops::ReceiptDomain::Session,
                            account_id,
                            generation,
                            session_digest,
                            provenance.claim_seq,
                            engram_core::client_ops::publish_claims_digest(&claims),
                            expires_at,
                        );
                        Response::from_json(&serde_json::json!({
                            "applied": true,
                            "claim_receipt": receipt,
                        }))
                    }
                    Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => {
                        typed_error(409, &code)
                    }
                    Err(error) => Response::error(error.to_string(), 500),
                },
            );
        }
        SessionRouteRequest::SessionRootsAttest {
            session_ref,
            device,
            mut roots,
        } => {
            roots.sort_unstable();
            roots.dedup();
            if roots.is_empty() {
                return Some(typed_error(409, "session_roots_empty"));
            }
            let path = req.path();
            let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
            let bucket = match account_do.env.bucket("ENGRAM_OBJECTS") {
                Ok(bucket) => bucket,
                Err(error) => return Some(Err(error)),
            };
            let mut materialize = Vec::new();
            for object_id in &roots {
                let object = match rows.object(object_id) {
                    Ok(Some(object)) => object,
                    Ok(None) => return Some(typed_error(409, "session_root_object_missing")),
                    Err(error) => return Some(Response::error(error.to_string(), 500)),
                };
                if object
                    .session_provenance
                    .as_ref()
                    .is_none_or(|provenance| provenance.session_ref != session_ref)
                {
                    return Some(typed_error(409, "session_root_provenance_mismatch"));
                }
                let key = crate::objects::object_key(account, object_id);
                match bucket.head(&key).await {
                    Ok(Some(_)) => materialize.push(*object_id),
                    Ok(None) => return Some(typed_error(409, "session_root_bytes_missing")),
                    Err(error) => return Some(Err(error)),
                }
            }
            let previous = match rows.session_roots(&session_ref, &device) {
                Ok(previous) => previous.map_or_else(Vec::new, |row| row.roots),
                Err(error) => return Some(Response::error(error.to_string(), 500)),
            };
            let mut effects = Vec::with_capacity(materialize.len().saturating_mul(2));
            for object_id in materialize {
                effects.push(rows_sql::Effect::UpdateObjectState {
                    id: object_id,
                    state: rows_sql::ObjectState::Live,
                });
                effects.push(rows_sql::Effect::UpdateObjectUnreferencedSince {
                    id: object_id,
                    at: Some(rows.request_time()),
                });
            }
            for object_id in roots.iter().filter(|root| !previous.contains(root)) {
                effects.push(rows_sql::Effect::InsertSessionRoot {
                    session_ref,
                    device,
                    object_id: *object_id,
                });
            }
            for object_id in previous.iter().filter(|root| !roots.contains(root)) {
                effects.push(rows_sql::Effect::RemoveSessionRoot {
                    session_ref,
                    device,
                    object_id: *object_id,
                });
            }
            if let Err(error) = super::apply_effects(rows, account_do, effects).await {
                return Some(Response::error(error.to_string(), 500));
            }
            SessionRouteRequest::SessionRootsAttest {
                session_ref,
                device,
                roots,
            }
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
        Ok(mut response) => {
            let status = response.status_code();
            let body = match response.bytes().await {
                Ok(body) => body,
                Err(error) => {
                    return Some(Response::error(
                        format!("session authority response failed: {error}"),
                        500,
                    ));
                }
            };
            Response::from_bytes(body).map(|response| response.with_status(status))
        }
        Err(error) => Response::error(format!("session authority failed: {error}"), 500),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}
