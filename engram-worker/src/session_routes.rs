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
    OutboxRead {
        session_ref: [u8; 16],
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
            Self::OutboxRead { session_ref } => Some((session_ref, SessionRequest::OutboxRead)),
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
    let authenticated_device = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    let Some(authenticated_device) = authenticated_device else {
        return Some(typed_error(403, "device_token_required"));
    };
    let request = match req.json::<SessionRouteRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_session_request")),
    };
    let owner = match &request {
        SessionRouteRequest::LeaseAcquire { holder, .. }
        | SessionRouteRequest::LeaseRenew { holder, .. }
        | SessionRouteRequest::LeaseRelease { holder, .. }
        | SessionRouteRequest::TokenHeadCas { holder, .. } => Some(*holder),
        SessionRouteRequest::SessionRootsAttest { device, .. } => Some(*device),
        SessionRouteRequest::LeaseRead { device, .. } => *device,
        _ => None,
    };
    if owner.is_some_and(|owner| owner != authenticated_device) {
        return Some(typed_error(403, "session_device_mismatch"));
    }
    if let SessionRouteRequest::TokenHeadCas { outbox_payload, .. } = &request {
        let payload =
            engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(
                outbox_payload,
            );
        let Ok(payload) = payload else {
            return Some(typed_error(400, "outbox_payload_malformed"));
        };
        if payload.ancestry_header.body.holder != authenticated_device {
            return Some(typed_error(403, "session_device_mismatch"));
        }
    }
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
                            Err(error) => return Some(crate::internal_error("session", &error)),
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
                        let expires_at = expires_at.min(
                            rows.request_time()
                                .saturating_add(crate::MAX_EDGE_UPLOAD_MS),
                        );
                        if let Err(error) = rows.refuse_receipt_while_purging() {
                            return Some(match error {
                                RowsError::Conflict(code) => typed_error(409, &code),
                                error => crate::internal_error("session", &error),
                            });
                        }
                        if let Err(error) = rows.record_receipt_deadline(expires_at) {
                            return Some(Response::error(error.to_string(), 500));
                        }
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
                    Err(RowsError::SessionClaimSeqConflict { watermark }) => Response::from_json(
                        &serde_json::json!({"code": "claim_seq_conflict", "watermark": watermark}),
                    )
                    .map(|response| response.with_status(409)),
                    Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => {
                        typed_error(409, &code)
                    }
                    Err(error) => crate::internal_error("session", &error),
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
            // The session object refuses a root set this large too. Refuse it
            // here as well, before the account rows below record the roots,
            // so an over-cap attestation leaves no trace on either object.
            if roots.len() > engram_core::cloud::token::MAX_PROTECTED_UNION {
                return Some(typed_error(409, "session_attest_roots_cap_exceeded"));
            }
            let path = req.path();
            let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
            let mut checks = Vec::with_capacity(roots.len());
            for object_id in &roots {
                let object = match rows.object(object_id) {
                    Ok(Some(object)) => object,
                    Ok(None) => return Some(typed_error(409, "session_root_object_missing")),
                    Err(error) => return Some(crate::internal_error("session", &error)),
                };
                if object
                    .session_provenance
                    .as_ref()
                    .is_none_or(|provenance| provenance.session_ref != session_ref)
                {
                    return Some(typed_error(409, "session_root_provenance_mismatch"));
                }
                // Attesting a root makes it `Live` and protects it, so R2 must
                // hold exactly the claimed bytes: the same size and `b3`
                // check settlement and publish admission make, not mere
                // existence. On a mismatch the whole attestation is refused
                // with a 409 naming the id. Nothing is recorded: the root
                // stays `Claimed`, gains no protection, and the device's
                // previous root set stays in force.
                checks.push((*object_id, object));
            }
            use futures_util::StreamExt;
            let mut results =
                futures_util::stream::iter(checks.into_iter().map(|(object_id, object)| {
                    let env = &account_do.env;
                    async move {
                        let result = crate::objects::r2_object_matches_binding(
                            env,
                            account,
                            &object_id,
                            object.wire_len,
                            &object.wire_b3,
                            crate::objects::TestHeadConcurrency::default(),
                        )
                        .await;
                        (object_id, result)
                    }
                }))
                .buffer_unordered(crate::objects::R2_HEAD_CONCURRENCY)
                .collect::<Vec<_>>()
                .await;
            rows.counting()
                .counters()
                .add_usage(rows_sql::metering::MeterDelta {
                    r2_class_b_ops: results.len() as u64,
                    ..Default::default()
                });
            // Prefer a transient R2 error to a refusal when both occur, so the
            // client retries. All HEADs finish before any decision is recorded.
            if let Some(index) = results.iter().position(|(_, result)| result.is_err()) {
                if let Err(error) = results.swap_remove(index).1 {
                    return Some(Err(error));
                }
            }
            for (object_id, result) in results {
                match result {
                    Ok(true) => {}
                    Ok(false) => {
                        return Some(
                            Response::from_json(&serde_json::json!({
                                "code": "session_root_bytes_unverified",
                                "object_id": hex(&object_id),
                            }))
                            .map(|response| response.with_status(409)),
                        )
                    }
                    Err(error) => return Some(Err(error)),
                }
            }
            // The heads above were awaits: the delete executor may have claimed
            // or deleted a root meanwhile. Re-read every root inside the write
            // transaction and refuse rather than resurrect it.
            let attest_roots = roots.clone();
            match account_do
                .in_row_transaction(rows, move |page| {
                    let effects = rows_sql::reclamation_tasks::session_roots_attest_effects(
                        &*page,
                        &session_ref,
                        &device,
                        &attest_roots,
                    )?;
                    page.apply(&effects)
                })
                .await
            {
                Ok(()) => {}
                Err(RowsError::Conflict(code)) => return Some(typed_error(409, &code)),
                Err(error) => return Some(crate::internal_error("session", &error)),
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
    if let Err(error) = rows.refuse_receipt_while_purging() {
        return Some(Response::error(error.to_string(), 409));
    }
    if let Err(error) = rows.record_session_object(&session_ref) {
        return Some(crate::internal_error("session registry", &error));
    }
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
    // The path names the account and session so the session object can
    // record them for its alarm, which has no request to read them from.
    let url = format!("https://do/session/{account}/{}/rows-op", hex(&session_ref));
    let forwarded = match Request::new_with_init(&url, &init) {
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
        Err(error) => crate::internal_error("session", &error),
    })
}

/// The session object's settlement delivery (`CLOUD_PLANE_V2.md` §5, step 7):
/// R2-head this session's claims named by one outbox entry, then decide and
/// apply every claim in one account transaction.
///
/// Status tells the session object what to do with its outbox row: 200 with
/// the committed report means decided (acknowledge it, or record its
/// refusals); anything else means nothing was committed and the entry must be
/// delivered again later. See `session_settle_url` for how the caller is
/// authenticated.
pub async fn settle<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let path = req.path();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let ["account", account, "session-settle"] = segments.as_slice() else {
        return typed_error(404, "not_found");
    };
    let account = (*account).to_string();
    // The edge marks every request it forwards; a settlement never comes
    // from the edge.
    let from_edge = req
        .headers()
        .get("x-engram-edge-request")
        .ok()
        .flatten()
        .is_some();
    let presented = req
        .headers()
        .get(crate::SESSION_SETTLE_MAC_HEADER)
        .ok()
        .flatten()
        .unwrap_or_default();
    let body = req.bytes().await?;
    let receipt_key = crate::receipt_key(&account_do.env)?;
    if from_edge || !crate::session_settle_mac_valid(&receipt_key, &account, &body, &presented) {
        return typed_error(403, "session_settle_unauthenticated");
    }
    let Ok(delivery) = serde_json::from_slice::<crate::session_sql_state::SettleDelivery>(&body)
    else {
        return typed_error(400, "malformed_session_settle");
    };
    if let Err(error) = rows.prepare_publish_schema() {
        return Response::error(format!("session settle storage unavailable: {error}"), 503);
    }
    let now = rows.request_time();
    let needed = match rows_sql::session_settle_heads_needed(
        rows,
        &delivery.session_ref,
        &delivery.object_ids,
        now,
    ) {
        Ok(needed) => needed,
        Err(error) => return Response::error(error.to_string(), 503),
    };
    // R2 is the witness that the bytes landed, read by this object: the same
    // size and `b3` metadata check publish admission makes. The heads run in
    // parallel; none of them decides anything until the transaction below.
    let checks = needed.into_iter().map(|binding| {
        let account = account.clone();
        async move {
            let matched = crate::objects::r2_object_matches_binding(
                &account_do.env,
                &account,
                &binding.object_id,
                binding.wire_len,
                &binding.wire_b3,
                crate::objects::TestHeadConcurrency::default(),
            )
            .await?;
            Ok::<_, worker::Error>(rows_sql::SessionSettleHead { binding, matched })
        }
    });
    use futures_util::StreamExt;
    let results = futures_util::stream::iter(checks)
        .buffer_unordered(crate::objects::R2_HEAD_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    rows.counting()
        .counters()
        .add_usage(rows_sql::metering::MeterDelta {
            r2_class_b_ops: results.len() as u64,
            ..Default::default()
        });
    let mut heads = Vec::with_capacity(results.len());
    for result in results {
        match result {
            Ok(head) => heads.push(head),
            Err(error) => return Response::error(format!("session settle R2 head: {error}"), 503),
        }
    }
    // The heads were awaits: rows may have changed. The decision re-reads
    // every row inside the transaction and refuses (transiently) a claim
    // whose binding no longer matches what was headed.
    let result = account_do
        .in_row_transaction(rows, move |write_rows| {
            let (effects, report) = rows_sql::session_settle(
                &*write_rows,
                &delivery.session_ref,
                &delivery.holder,
                &delivery.object_ids,
                &heads,
                now,
            )?;
            write_rows.apply(&effects)?;
            Ok(report)
        })
        .await;
    match result {
        Ok(report) => Response::from_json(&report),
        Err(RowsError::Conflict(code)) => typed_error(503, &code),
        Err(error) => Response::error(error.to_string(), 503),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}
