use super::*;
use crate::typed_error;
use rows_sql::{AccountRows, ObjectRow, RowsError};
use serde::Deserialize;
use worker::{Method, Request, RequestInit, Response, Result};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionClaimBatchRequest {
    claims: Vec<engram_core::cloud::rows::SessionClaimWire>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum SessionRouteRequest {
    SessionClaimWatermark {
        session_ref: [u8; 16],
        account_generation: u64,
    },
    SessionClaimBatch(SessionClaimBatchRequest),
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
        token_seq: u64,
        #[serde(default)]
        index_ids: Vec<[u8; 16]>,
    },
    OutboxRead {
        session_ref: [u8; 16],
    },
}

impl SessionRouteRequest {
    fn session_request(self) -> Option<([u8; 16], crate::session_sql_state::SessionRequest)> {
        use crate::session_sql_state::SessionRequest;
        match self {
            Self::SessionClaimBatch(_) | Self::SessionClaimWatermark { .. } => None,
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
                    account_incarnation: [0; 16],
                    candidate_generation: 0,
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
                token_seq,
                ..
            } => Some((
                session_ref,
                SessionRequest::SessionRootsAttest {
                    device,
                    roots,
                    token_seq,
                },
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
    if req.method() == Method::Post && req.path().contains("/session-index/") {
        return Some(register_index(req, rows, account_do).await);
    }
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
    let (request, prepared_incarnation) = match request {
        SessionRouteRequest::SessionClaimWatermark {
            session_ref,
            account_generation,
        } => {
            // The account row is authoritative even if a holder dies before
            // notifying the session object about its last accepted claim.
            let generation = match rows.registers() {
                Ok(registers) => registers.account_generation,
                Err(error) => return Some(crate::internal_error("session", &error)),
            };
            if generation != account_generation {
                return Some(typed_error(409, "account_generation_mismatch"));
            }
            return Some(match rows.session_watermark(&session_ref) {
                Ok(row) => Response::from_json(
                    &serde_json::json!({"claim_seq": row.map_or(0, |row| row.watermark)}),
                ),
                Err(error) => crate::internal_error("session", &error),
            });
        }
        SessionRouteRequest::SessionClaimBatch(SessionClaimBatchRequest { claims }) => {
            // A full batch at the per-entry encoding bound stays far below the
            // session route's declared-length limit at the edge.
            if claims.is_empty()
                || claims.len() > engram_core::cloud::token::MAX_SESSION_CLAIM_BATCH
            {
                return Some(typed_error(400, "session_claim_batch_size_invalid"));
            }
            let claims: Vec<ObjectRow> = claims.into_iter().map(ObjectRow::from).collect();
            let claim = &claims[0];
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
            let Some((account_id, mut provenance, mut expires_at, _)) = receipt_input else {
                return Some(typed_error(400, "session_claim_binding_invalid"));
            };
            let mut publish_claims = Vec::with_capacity(claims.len());
            let mut seen = std::collections::BTreeSet::new();
            for claim in &claims {
                if claim.session_provenance.as_ref().is_none_or(|p| {
                    p.session_ref != provenance.session_ref
                        || p.account_generation != provenance.account_generation
                }) || claim.claim_expiry.is_none()
                    || engram_core::envelope::ObjectType::from_u8(claim.object_type).is_none()
                    || !seen.insert(claim.object_id)
                {
                    return Some(typed_error(400, "session_claim_binding_invalid"));
                }
                provenance.claim_seq = provenance
                    .claim_seq
                    .max(claim.session_provenance.as_ref().unwrap().claim_seq);
                expires_at = expires_at.min(claim.claim_expiry.unwrap());
                publish_claims.push(engram_core::client_ops::PublishClaim {
                    object_id: claim.object_id,
                    object_type: claim.object_type,
                    wire_len: claim.wire_len,
                    wire_b3: claim.wire_b3,
                });
            }
            let now = rows.request_time();
            let expires_at = expires_at.min(now.saturating_add(crate::MAX_EDGE_UPLOAD_MS));
            let ceiling_account = hex(&account_id);
            return Some(
                match account_do
                    .in_ownership_transaction(rows, move |page| {
                        require_enrolled(&*page, &authenticated_device)?;
                        page.refuse_receipt_while_purging()?;
                        apply_claim_batch(page, &ceiling_account, claims, now)?;
                        page.record_receipt_deadline(expires_at)
                    })
                    .await
                {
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
                        let claims = publish_claims;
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
                    Err(RowsError::SessionClaimSeqConflict { watermark }) => Response::from_json(
                        &serde_json::json!({"code": "claim_seq_conflict", "watermark": watermark}),
                    )
                    .map(|response| response.with_status(409)),
                    Err(RowsError::Conflict(code)) => typed_error(409, &code),
                    Err(RowsError::InvalidInput(code)) => typed_error(400, &code),
                    Err(error) => crate::internal_error("session", &error),
                },
            );
        }
        SessionRouteRequest::SessionRootsAttest {
            session_ref,
            device,
            mut roots,
            index_ids,
            token_seq,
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
            // Remember which enrollment of this account admitted the request.
            // The R2 HEADs below are awaits, during which the account can be
            // purged and created again under the same id with this device
            // enrolled again; the transaction that records roots refuses the
            // request unless the account is still that enrollment.
            let admitted_incarnation = match rows.registers() {
                Ok(registers) if registers.account_incarnation != [0; 16] => {
                    registers.account_incarnation
                }
                Ok(_) => match account_do
                    .in_ownership_transaction(rows, ensure_account_incarnation)
                    .await
                {
                    Ok(incarnation) => incarnation,
                    Err(error) => return Some(index_error(error)),
                },
                Err(error) => return Some(index_error(error)),
            };
            if let Err(error) = require_recorded_indexes(rows, &index_ids) {
                return Some(index_error(error));
            }
            if let Err(error) = rows_sql::reclamation_tasks::session_roots_attest_effects(
                rows,
                &session_ref,
                &device,
                &roots,
                token_seq,
            ) {
                return Some(root_admission_error(error));
            }
            let path = req.path();
            let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
            let mut checks = Vec::with_capacity(roots.len());
            let mut objects = Vec::with_capacity(roots.len());
            for chunk in roots.chunks(rows_sql::PUBLISH_BATCH_CAP) {
                let ids = match rows_sql::IdSet::<256>::new(chunk.to_vec()) {
                    Ok(ids) => ids,
                    Err(error) => return Some(index_error(error)),
                };
                match rows.objects(&ids) {
                    Ok(batch) => objects.extend(batch),
                    Err(error) => return Some(index_error(error)),
                }
            }
            for (object_id, object) in roots.iter().zip(objects) {
                let Some(object) = object else {
                    return Some(root_admission_error(RowsError::Conflict(
                        "session_root_object_missing".into(),
                    )));
                };
                // Attesting a root makes it `Live` and protects it, so R2 must
                // hold exactly the claimed bytes: the same size and `b3`
                // check settlement and publish admission make, not mere
                // existence. On a mismatch the whole attestation is refused
                // with a 409 naming the id. Nothing is recorded: the root
                // stays `Claimed`, gains no protection, and the device's
                // previous root set stays in force.
                checks.push((*object_id, object));
            }
            let needed = match rows_sql::session_settle_heads_needed(
                rows,
                &session_ref,
                &roots,
                rows.request_time(),
            ) {
                Ok(needed) => needed,
                Err(error) => return Some(root_admission_error(error)),
            };
            let mut checked: std::collections::BTreeSet<_> =
                checks.iter().map(|(id, _)| *id).collect();
            let missing: Vec<_> = needed
                .into_iter()
                .filter_map(|binding| {
                    checked
                        .insert(binding.object_id)
                        .then_some(binding.object_id)
                })
                .collect();
            for chunk in missing.chunks(rows_sql::PUBLISH_BATCH_CAP) {
                let ids = match rows_sql::IdSet::<256>::new(chunk.to_vec()) {
                    Ok(ids) => ids,
                    Err(error) => return Some(index_error(error)),
                };
                let objects = match rows.objects(&ids) {
                    Ok(objects) => objects,
                    Err(error) => return Some(index_error(error)),
                };
                for (id, object) in chunk.iter().zip(objects) {
                    let Some(object) = object else {
                        return Some(root_admission_error(RowsError::Conflict(
                            "session_root_object_missing".into(),
                        )));
                    };
                    checks.push((*id, object));
                }
            }
            let heads: Vec<_> = checks
                .iter()
                .map(|(id, object)| rows_sql::SessionSettleHead {
                    binding: rows_sql::SessionSettleBinding {
                        object_id: *id,
                        object_type: object.object_type,
                        wire_len: object.wire_len,
                        wire_b3: object.wire_b3,
                    },
                    matched: true,
                })
                .collect();
            use futures_util::StreamExt;
            let results =
                futures_util::stream::iter(checks.into_iter().map(|(object_id, object)| {
                    let env = &account_do.env;
                    async move {
                        if crate::test_hooks_enabled(env) {
                            account_do.test_session_attest_head_pause.wait().await?;
                        }
                        let result = crate::objects::r2_object_matches_binding(
                            env,
                            account,
                            &object_id,
                            object.wire_len,
                            &object.wire_b3,
                            crate::objects::TestHeadConcurrency::default(),
                        )
                        .await;
                        Ok::<_, Error>((object_id, result))
                    }
                }))
                .buffer_unordered(crate::objects::R2_HEAD_CONCURRENCY)
                .collect::<Vec<_>>()
                .await;
            let mut results = match results.into_iter().collect::<Result<Vec<_>>>() {
                Ok(results) => results,
                Err(error) => return Some(Err(error)),
            };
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
            let byte_refusal = results
                .into_iter()
                .find_map(|(id, result)| matches!(result, Ok(false)).then_some(id));
            let attest_roots = roots.clone();
            let attest_indexes = index_ids.clone();
            // `device` is the device that signed this request: the owner
            // check at the top of this function refuses a request naming any
            // other device.
            match account_do
                .in_ownership_transaction(rows, move |page| {
                    commit_roots_attestation(
                        page,
                        admitted_incarnation,
                        &session_ref,
                        &device,
                        &attest_roots,
                        &attest_indexes,
                        &heads,
                        token_seq,
                        byte_refusal,
                    )
                })
                .await
            {
                Ok(None) => {}
                Ok(Some(object_id)) => {
                    return Some(
                        Response::from_json(&serde_json::json!({
                            "code":"session_root_bytes_unverified", "object_id":hex(&object_id),
                        }))
                        .map(|response| response.with_status(409)),
                    )
                }
                Err(error) => return Some(root_admission_error(error)),
            }
            (
                SessionRouteRequest::SessionRootsAttest {
                    session_ref,
                    device,
                    roots,
                    index_ids,
                    token_seq,
                },
                Some((
                    admitted_incarnation,
                    "session_attestation_incarnation_mismatch",
                )),
            )
        }
        request => (request, None),
    };

    let Some((session_ref, mut request)) = request.session_request() else {
        return Some(typed_error(400, "invalid_session_request"));
    };
    let path = req.path();
    let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
    if let Err(error) = rows.refuse_receipt_while_purging() {
        return Some(index_error(error));
    }
    // The enrollment this request is admitted under. Every forward below is
    // bound to it: the awaits that follow (this session's lock, the purge
    // gate, a cancellation forward) can outlast a purge and a new genesis
    // for the same account id, and a request admitted under the earlier
    // enrollment must not reach the new enrollment's session store.
    let admitted = match account_do
        .in_ownership_transaction(rows, move |page| admit_session_request(page, &session_ref))
        .await
    {
        Ok(incarnation) => incarnation,
        Err(error) => return Some(index_error(error)),
    };
    if let crate::session_sql_state::SessionRequest::TokenHeadCas {
        seq,
        blob_b3,
        holder,
        outbox_payload,
        ..
    } = &request
    {
        // Serialize this session's forwards through their replies: a
        // concurrent head read must not discard protection for a forward
        // still in flight. Every row this protects is per session (the
        // candidate-generation counter and the settlement holds are keyed by
        // session_ref, and a hold only covers objects of its own session),
        // so forwards for different sessions run concurrently.
        let _writer = account_do.session_forward_locks.lock(session_ref).await;
        let candidate = (*seq, *blob_b3);
        let payload =
            match engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(
                outbox_payload,
            ) {
                Ok(payload) => payload,
                Err(_) => return Some(typed_error(400, "outbox_payload_malformed")),
            };
        let current = match rows.session_settle_hold(&session_ref, holder) {
            Ok(current) => current,
            Err(error) => return Some(index_error(error)),
        };
        if current
            .as_ref()
            .and_then(|h| h.provisional.as_ref())
            .is_some_and(|t| (t.seq, t.blob_b3) != candidate)
        {
            if crate::test_hooks_enabled(&account_do.env)
                && req
                    .headers()
                    .get("x-engram-test-session-head-unavailable")
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some("yes")
            {
                return Some(typed_error(503, "session_hold_head_unresolved"));
            }
            let provisional = current
                .as_ref()
                .and_then(|hold| hold.provisional.as_ref())
                .unwrap();
            let cancelled_candidate = (provisional.seq, provisional.blob_b3);
            // The cancellation is made under the enrollment that admitted
            // this request. The hold was read after this session's lock was
            // taken; if a purge and a new genesis completed while the lock
            // was awaited, the hold belongs to the new enrollment, and both
            // the forward and the resolution below refuse.
            let cancel_incarnation = admitted;
            let read = forward_session(
                account_do,
                rows,
                account,
                session_ref,
                &crate::session_sql_state::SessionRequest::CancelCandidate {
                    seq: provisional.seq,
                    blob_b3: provisional.blob_b3,
                    candidate_generation: provisional.candidate_generation,
                },
                (cancel_incarnation, "session_hold_incarnation_mismatch"),
                ForwardTest {
                    req,
                    crash_before_arm: false,
                },
            )
            .await;
            let mut response = match read {
                Ok(response) if response.status_code() == 200 => response,
                _ => return Some(typed_error(503, "session_hold_head_unresolved")),
            };
            let status: serde_json::Value = match response.json().await {
                Ok(status) => status,
                Err(_) => return Some(typed_error(503, "session_hold_head_unresolved")),
            };
            let outcome = match status["outcome"].as_str() {
                Some("committed") => "committed",
                Some("superseded") => "superseded",
                Some("cancelled") => "cancelled",
                _ => return Some(typed_error(503, "session_hold_head_unresolved")),
            };
            let holder = *holder;
            if let Err(error) = account_do
                .in_ownership_transaction(rows, move |page| {
                    resolve_cancelled_candidate(
                        page,
                        cancel_incarnation,
                        &session_ref,
                        &holder,
                        current.as_ref(),
                        cancelled_candidate,
                        outcome,
                    )
                })
                .await
            {
                return Some(match error {
                    RowsError::Conflict(code) if code == "session_hold_incarnation_mismatch" => {
                        typed_error(409, &code)
                    }
                    RowsError::Conflict(_) => typed_error(503, "session_hold_head_unresolved"),
                    error => index_error(error),
                });
            }
        }
        let holder = *holder;
        if let Err(error) = account_do.session_hold_test_pause(false).await {
            return Some(Err(error));
        }
        let prepared = account_do
            .in_ownership_transaction(rows, move |page| {
                require_enrolled(&*page, &authenticated_device)?;
                page.refuse_receipt_while_purging()?;
                // Still the enrollment that admitted this request: the hold
                // prepared here must describe the account the forward below
                // is bound to.
                require_admitted_incarnation(
                    &*page,
                    admitted,
                    "session_hold_incarnation_mismatch",
                )?;
                // Public token and attestation requests can only reach the
                // session store through this account: lib.rs::classify_edge_route
                // and lib.rs::fetch_inner route them here; forward_session
                // sends the private /rows-op request only after admission.
                // Only account rows record who owns each object. Check them
                // and save the deletion hold in one transaction before forwarding.
                let effects = rows_sql::prepare_session_settle_hold(
                    &*page,
                    session_ref,
                    holder,
                    candidate.0,
                    candidate.1,
                    &payload.protected_union,
                )?;
                page.apply(&effects)?;
                let generation = page
                    .session_settle_hold(&session_ref, &holder)?
                    .and_then(|hold| {
                        hold.provisional
                            .iter()
                            .chain(&hold.committed)
                            .find(|token| (token.seq, token.blob_b3) == candidate)
                            .map(|token| token.candidate_generation)
                    })
                    .ok_or_else(|| RowsError::Conflict("session_hold_head_unresolved".into()))?;
                Ok((generation, admitted))
            })
            .await;
        let (generation, incarnation) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return Some(root_admission_error(error)),
        };
        if let crate::session_sql_state::SessionRequest::TokenHeadCas {
            candidate_generation,
            account_incarnation,
            ..
        } = &mut request
        {
            *candidate_generation = generation;
            *account_incarnation = incarnation;
        }
        // A refusal alone cannot release a hold: a delayed forward may still
        // commit. Only a committed head or a durable cancellation resolves it.
        if crate::test_hooks_enabled(&account_do.env)
            && req
                .headers()
                .get("x-engram-test-session-crash-before-forward")
                .ok()
                .flatten()
                .as_deref()
                == Some("yes")
        {
            return Some(typed_error(503, "session_crash_before_forward"));
        }
        let crash = crate::test_hooks_enabled(&account_do.env)
            && req
                .headers()
                .get("x-engram-test-session-crash-before-arm")
                .ok()
                .flatten()
                .as_deref()
                == Some("yes");
        let mut response = forward_session(
            account_do,
            rows,
            account,
            session_ref,
            &request,
            (incarnation, "session_hold_incarnation_mismatch"),
            ForwardTest {
                req,
                crash_before_arm: crash,
            },
        )
        .await;
        if response.as_ref().is_ok_and(|r| r.status_code() == 200) {
            if let Err(error) = account_do.session_hold_test_pause(true).await {
                return Some(Err(error));
            }
            if let Err(error) = account_do
                .in_ownership_transaction(rows, move |page| {
                    promote_forwarded_hold(page, incarnation, &session_ref, &holder, candidate)
                })
                .await
            {
                return Some(index_error(error));
            }
        }
        if response
            .as_ref()
            .is_ok_and(|response| matches!(response.status_code(), 404 | 409 | 429))
        {
            let response_body = match response.as_mut().unwrap().json::<serde_json::Value>().await {
                Ok(body) => body,
                Err(_) => return Some(response),
            };
            let head = serde_json::from_value::<crate::session_sql_state::SessionTokenHeadRow>(
                response_body["head"].clone(),
            )
            .ok()
            .map(|head| (head.seq, head.blob_b3));
            let status_code = response.as_ref().unwrap().status_code();
            let cancelled = response_body["code"] == "token_candidate_cancelled";
            response = Response::from_json(&response_body).map(|r| r.with_status(status_code));
            if let Err(error) = account_do
                .in_ownership_transaction(rows, move |page| {
                    release_refused_hold(
                        page,
                        incarnation,
                        &session_ref,
                        &holder,
                        candidate,
                        head,
                        cancelled,
                    )
                })
                .await
            {
                return Some(index_error(error));
            }
        }
        return Some(response);
    }
    Some(
        forward_session(
            account_do,
            rows,
            account,
            session_ref,
            &request,
            prepared_incarnation.unwrap_or((admitted, "session_forward_incarnation_mismatch")),
            ForwardTest {
                req,
                crash_before_arm: false,
            },
        )
        .await,
    )
}

/// The account-side admission of a session request, before it waits for
/// anything: records the session so purge will erase its store, and returns
/// the incarnation of the enrollment that admits it. Accounts created before
/// incarnations existed are given one here. A request for an account that a
/// purge has already removed is refused, so it cannot record a session or
/// acquire an incarnation for an account that does not exist.
fn admit_session_request<B: rows_sql::SqlBackend>(
    page: &mut rows_sql::SqlRows<B>,
    session_ref: &[u8; 16],
) -> std::result::Result<[u8; 16], RowsError> {
    if !page.account_exists()? {
        return Err(RowsError::NotFound("account_not_found".into()));
    }
    page.record_session_object(session_ref)?;
    ensure_account_incarnation(page)
}

/// The account-side admission of one forward to a session object, run in a
/// transaction after the forward has passed the purge gate. A purge in
/// progress refuses it (the durable fence). `prepared` is the incarnation the
/// request was admitted (or its account rows recorded) under, with the code
/// to refuse with: a purge and a new genesis for this account id can complete
/// while the caller awaited, and its request then describes the earlier
/// enrollment, so it must not reach the new enrollment's session store. Every
/// forward carries one; none is exempt, because even a read records the
/// session on the account and wakes the session object's delivery alarm.
fn admit_forward<B: rows_sql::SqlBackend>(
    page: &mut rows_sql::SqlRows<B>,
    session_ref: &[u8; 16],
    prepared: ([u8; 16], &str),
) -> std::result::Result<(), RowsError> {
    page.refuse_receipt_while_purging()?;
    let (incarnation, code) = prepared;
    require_admitted_incarnation(&*page, incarnation, code)?;
    page.record_session_object(session_ref)
}

/// Test controls a forward carries to the session object. Both take effect only
/// in a build with test hooks enabled; a deployed Worker ignores them.
struct ForwardTest<'a> {
    /// The incoming request, whose test clock header is passed on.
    req: &'a Request,
    /// Ask the session object to stop before arming its alarm.
    crash_before_arm: bool,
}

async fn forward_session<B: rows_sql::SqlBackend + 'static>(
    account_do: &EngramAccountDo,
    rows: &rows_sql::SqlRows<B>,
    account: &str,
    session_ref: [u8; 16],
    request: &crate::session_sql_state::SessionRequest,
    prepared: ([u8; 16], &'static str),
    test: ForwardTest<'_>,
) -> Result<Response> {
    account_do
        .session_forward_test_pause(SessionPauseStage::Admitted, session_ref)
        .await?;
    // Purge waits for forwards already dispatched, and later forwards recheck
    // the durable fence before touching a session store that purge has erased.
    // Forwards to different sessions pass the gate together.
    let _forward = account_do.session_purge_gate.forward().await;
    if let Err(error) = account_do
        .in_ownership_transaction(rows, move |page| {
            admit_forward(page, &session_ref, prepared)
        })
        .await
    {
        return index_error(error);
    }
    account_do
        .session_forward_test_pause(SessionPauseStage::Forward, session_ref)
        .await?;
    let namespace = account_do.env.durable_object("ENGRAM_SESSION")?;
    let stub = namespace
        .id_from_name(&format!("{account}:{}", hex(&session_ref)))?
        .get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let headers = worker::Headers::new();
    if test.crash_before_arm {
        headers.set("x-engram-test-session-crash-before-arm", "yes")?;
    }
    // The session object must see the same test clock as the account object
    // so pacing tests do not depend on the time spent forwarding the request.
    if crate::test_hooks_enabled(&account_do.env) {
        if let Some(now) = test.req.headers().get(crate::TEST_CLOCK_HEADER)? {
            headers.set(crate::TEST_CLOCK_HEADER, &now)?;
        }
    }
    init.with_headers(headers);
    init.with_body(Some(serde_json::to_string(request)?.into()));
    let url = format!("https://do/session/{account}/{}/rows-op", hex(&session_ref));
    let mut response = stub
        .fetch_with_request(Request::new_with_init(&url, &init)?)
        .await?;
    let status = response.status_code();
    if let Some(usage) = response.headers().get(crate::SESSION_USAGE_HEADER)? {
        let delta = serde_json::from_str::<crate::metering::MeterDelta>(&usage)?;
        rows.counting().counters().add_usage(delta);
        if crate::test_hooks_enabled(&account_do.env) {
            // Observe the request's actual billable counter before background
            // alarms can add their independent requests to the stored total.
            account_do
                .test_session_do_requests
                .set(rows.counting().counters().metered_usage().do_requests);
        }
    }
    Response::from_bytes(response.bytes().await?).map(|response| response.with_status(status))
}

/// Handles one settlement request from a session object. After the session
/// object commits a token update, it queues an outbox entry naming that
/// update's uploaded claims and sends it here. This checks each claim's bytes
/// in R2, then decides and applies every claim in one account transaction
/// (design: `CLOUD_PLANE_V2.md` §5, step 7).
///
/// Status tells the session object what to do with its outbox row: 200 with
/// the committed report means decided (acknowledge it, or record its
/// refusals). An incarnation or candidate mismatch is terminal and commits
/// nothing; other failures retry later. See `session_settle_url` for how the caller is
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
    if let Err(error) = validate_delivery(rows, &delivery) {
        return settlement_error(error);
    }
    if let Err(error) = require_recorded_indexes(rows, &delivery.index_ids) {
        return index_error(error);
    }
    let now = rows.request_time();
    let needed = match rows_sql::session_settle_heads_needed(
        rows,
        &delivery.session_ref,
        &delivery.object_ids,
        now,
    ) {
        Ok(needed) => needed,
        Err(RowsError::Conflict(code)) if code == "index_membership_unrecorded" => {
            return typed_error(409, &code)
        }
        Err(error) => return crate::internal_unavailable("session settle", &error),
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
            Err(error) => return crate::internal_unavailable("session settle R2", &error),
        }
    }
    // The heads were awaits: rows may have changed. The decision re-reads
    // every row inside the transaction and refuses (transiently) a claim
    // whose binding no longer matches what was headed.
    let result = account_do
        .in_ownership_transaction(rows, move |write_rows| {
            validate_delivery(&*write_rows, &delivery)?;
            require_recorded_indexes(&*write_rows, &delivery.index_ids)?;
            let (mut effects, report) = rows_sql::session_settle(
                &*write_rows,
                &delivery.session_ref,
                &delivery.holder,
                &delivery.object_ids,
                &heads,
                now,
            )?;
            if report.refused.is_empty() {
                effects.extend(rows_sql::clear_settled_session_hold(
                    &*write_rows,
                    &delivery.session_ref,
                    &delivery.holder,
                    (delivery.seq, delivery.blob_b3),
                )?);
            }
            write_rows.apply(&effects)?;
            Ok(crate::session_sql_state::SettleAcknowledgement {
                account_incarnation: delivery.account_incarnation,
                seq: delivery.seq,
                blob_b3: delivery.blob_b3,
                report,
            })
        })
        .await;
    match result {
        Ok(report) => Response::from_json(&report),
        Err(error) => settlement_error(error),
    }
}

fn validate_delivery(
    rows: &impl AccountRows,
    delivery: &crate::session_sql_state::SettleDelivery,
) -> std::result::Result<(), RowsError> {
    rows_sql::validate_session_settlement(
        rows,
        delivery.account_incarnation,
        &delivery.session_ref,
        &delivery.holder,
        (delivery.seq, delivery.blob_b3),
    )
}

fn settlement_error(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code)
            if matches!(
                code.as_str(),
                "session_settle_incarnation_mismatch"
                    | "session_settle_candidate_mismatch"
                    | "index_membership_unrecorded"
            ) =>
        {
            typed_error(409, &code)
        }
        RowsError::Conflict(code) => typed_error(503, &code),
        error => crate::internal_unavailable("session settle", &error),
    }
}

fn apply_claim_batch<S: AccountRows>(
    page: &mut S,
    account: &str,
    claims: Vec<ObjectRow>,
    now: u64,
) -> std::result::Result<(), RowsError> {
    if page.registers()?.purging {
        return Err(RowsError::Conflict("purge_in_progress".into()));
    }
    let mut watermark: Option<rows_sql::SessionWatermark> = None;
    let mut expiry: Option<u64> = None;
    for claim in claims {
        let requested_bytes = claim.wire_len;
        // The registers still hold this claim's starting state when it is
        // refused, because none of its changes have been applied yet.
        let mut effects =
            rows_sql::session_claim_batch_member(&*page, claim, now).map_err(|error| {
                rows_sql::note_storage_ceiling(&*page, account, requested_bytes, error)
            })?;
        for effect in &effects {
            if let rows_sql::Effect::InsertObject(row) = effect {
                if row.state == rows_sql::ObjectState::Claimed {
                    expiry = expiry.into_iter().chain(row.claim_expiry).min();
                }
            }
        }
        // Admit every binding against the batch's starting watermark, then
        // publish the greatest new sequence after the whole batch succeeds.
        effects.retain(|effect| {
            if let rows_sql::Effect::UpsertSessionWatermark(next) = effect {
                if watermark
                    .as_ref()
                    .is_none_or(|current| next.watermark > current.watermark)
                {
                    watermark = Some(next.clone());
                }
                false
            } else {
                true
            }
        });
        page.apply(&effects)?;
    }
    if let Some(watermark) = watermark {
        page.apply(&[rows_sql::Effect::UpsertSessionWatermark(watermark)])?;
    }
    if expiry.is_some() {
        page.apply(&rows_sql::arm_session_claim_sweep(&*page, expiry)?)?;
    }
    Ok(())
}

async fn register_index<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let path = req.path();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let ["a" | "account", account, "session-index", session, index, operation] = parts.as_slice()
    else {
        return typed_error(400, "index_request_malformed");
    };
    let Some(account_id) = hex_to_array::<16>(account) else {
        return typed_error(400, "index_request_malformed");
    };
    let Some(session_ref) = hex_to_array::<16>(session) else {
        return typed_error(400, "index_request_malformed");
    };
    let Some(index_id) = hex_to_array::<16>(index) else {
        return typed_error(400, "index_request_malformed");
    };
    let Some(device) = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|v| hex_to_array::<16>(&v))
    else {
        return typed_error(403, "device_token_required");
    };
    let body = req.bytes().await?;
    let result = match *operation {
        "declare" => {
            let declaration = match rows_sql::SignedIndexDeclaration::decode(index_id, &body) {
                Ok(value) => value,
                Err(error) => return index_error(error),
            };
            if let Err(code) = crate::bounded_sql_integer(declaration.registration.child_count) {
                return typed_error(400, code);
            }
            let bound = match rows.resolve_bound_device(&declaration.signer_pubkey) {
                Ok(value) => value,
                Err(error) => return index_error(error),
            };
            if let Err(code) =
                verify_index_declaration(&declaration, &account_id, &session_ref, device, bound)
            {
                return typed_error(403, code);
            }
            account_do
                .in_ownership_transaction(rows, move |page| {
                    require_enrolled(&*page, &device)?;
                    if page.registers()?.purging {
                        return Err(RowsError::Conflict("purge_in_progress".into()));
                    }
                    let effects =
                        rows_sql::declare_index(&*page, declaration.registration, device)?;
                    page.apply(&effects)?;
                    Ok((false, ensure_account_incarnation(page)?))
                })
                .await
        }
        "chunk" => {
            let children = match rows_sql::decode_index_chunk(&body) {
                Ok(value) => value,
                Err(error) => return index_error(error),
            };
            account_do
                .in_ownership_transaction(rows, move |page| {
                    if page.registers()?.purging {
                        return Err(RowsError::Conflict("purge_in_progress".into()));
                    }
                    authorize_index_mutation(&*page, &index_id, &device)?;
                    let outcome = rows_sql::register_index_chunk(&*page, index_id, &children)?;
                    page.apply(outcome.effects())?;
                    // A chunk is not forwarded, so it needs no incarnation.
                    Ok((
                        matches!(outcome, rows_sql::IndexChunkOutcome::ChildrenMismatch(_)),
                        [0; 16],
                    ))
                })
                .await
        }
        "finalize" => {
            if let Err(error) = rows_sql::decode_index_finalize(&body) {
                return index_error(error);
            }
            account_do
                .in_ownership_transaction(rows, move |page| {
                    if page.registers()?.purging {
                        return Err(RowsError::Conflict("purge_in_progress".into()));
                    }
                    authorize_index_mutation(&*page, &index_id, &device)?;
                    let outcome = rows_sql::finalize_index(&*page, index_id)?;
                    page.apply(outcome.effects())?;
                    let mismatch =
                        matches!(outcome, rows_sql::IndexFinalizeOutcome::ChildrenMismatch(_));
                    Ok((mismatch, ensure_account_incarnation(page)?))
                })
                .await
        }
        _ => return typed_error(400, "index_request_malformed"),
    };
    // The incarnation the registration was recorded under, read in the same
    // transaction that recorded it.
    let recorded = match result {
        Err(error) => return index_error(error),
        Ok((true, _)) => return typed_error(409, "index_children_mismatch"),
        Ok((false, incarnation)) => incarnation,
    };
    if *operation == "chunk" {
        return Response::from_json(&serde_json::json!({"applied": true}));
    }
    // A committed registration is retryable if the authoritative session
    // push fails. Never acknowledge it until the session object acknowledges.
    // The push is bound to the enrollment that recorded the registration: a
    // purge and a new genesis while it waits for the purge gate must not let
    // the earlier enrollment's index reach the new enrollment's session store.
    forward_session(
        account_do,
        rows,
        account,
        session_ref,
        &crate::session_sql_state::SessionRequest::IndexMembership {
            index_id,
            finalized: *operation == "finalize",
        },
        (recorded, "session_index_incarnation_mismatch"),
        ForwardTest {
            req,
            crash_before_arm: false,
        },
    )
    .await
}

fn index_error(error: RowsError) -> Result<Response> {
    match error {
        RowsError::SessionUnionForeignObject { object_id } => Response::from_json(
            &serde_json::json!({"code":"session_union_foreign_object", "object_id":hex(&object_id)}),
        ).map(|response| response.with_status(409)),
        RowsError::Conflict(code)
            if matches!(
                code.as_str(),
                "device_not_enrolled" | "index_signer_mismatch" | "index_owner_missing"
            ) =>
        {
            typed_error(403, &code)
        }
        RowsError::Conflict(code) => typed_error(409, &code),
        RowsError::InvalidInput(code) => typed_error(400, &code),
        RowsError::NotFound(code) => typed_error(404, &code),
        error => crate::internal_error("index registration", &error),
    }
}

fn root_admission_error(error: RowsError) -> Result<Response> {
    if let RowsError::Conflict(detail) = &error {
        if deletion_family_refusal(detail) {
            // A token naming a deleted or missing root or index child cannot
            // be retried unchanged. The client uses this single refusal code to
            // rebuild its uncommitted WAL with fresh object identities.
            return Response::from_json(
                &serde_json::json!({"code":"session_root_delete_pending","detail":detail}),
            )
            .map(|response| response.with_status(409));
        }
    }
    index_error(error)
}

fn deletion_family_refusal(detail: &str) -> bool {
    matches!(
        detail,
        "session_root_delete_pending"
            | "session_root_delete_claimed"
            | "session_index_child_deleted"
            | "session_index_child_missing"
            | "session_claim_missing"
            | "session_root_object_missing"
            | "claim_expired"
            | "claim_generation_superseded"
    )
}

fn authorize_index_mutation(
    rows: &impl AccountRows,
    index_id: &[u8; 16],
    device: &[u8; 16],
) -> rows_sql::R<()> {
    require_enrolled(rows, device)?;
    let registration = rows
        .index_registration(index_id)?
        .ok_or_else(|| RowsError::NotFound("index_registration_missing".into()))?;
    if registration.declared_by == [0; 16] {
        return Err(RowsError::Conflict("index_owner_missing".into()));
    }
    if registration.declared_by != *device {
        return Err(RowsError::Conflict("index_signer_mismatch".into()));
    }
    Ok(())
}

fn verify_index_declaration(
    declaration: &rows_sql::SignedIndexDeclaration,
    account: &[u8; 16],
    session: &[u8; 16],
    device: [u8; 16],
    bound: Option<[u8; 16]>,
) -> std::result::Result<(), &'static str> {
    let bound = bound.ok_or("device_not_enrolled")?;
    if bound != device {
        return Err("session_device_mismatch");
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&declaration.signer_pubkey)
        .map_err(|_| "index_signature_invalid")?;
    key.verify_strict(
        &declaration.signing_bytes(account, session),
        &ed25519_dalek::Signature::from_bytes(&declaration.signature),
    )
    .map_err(|_| "index_signature_invalid")
}

/// Returns the account's incarnation: a random id, minted when the account is
/// created and wiped by purge, that distinguishes this account from a later
/// one re-created under the same account id. Accounts created before this id
/// existed have none, so one is assigned here on first use.
fn ensure_account_incarnation<S: AccountRows>(
    page: &mut S,
) -> std::result::Result<[u8; 16], RowsError> {
    let mut registers = page.registers()?;
    if registers.account_incarnation == [0; 16] {
        getrandom::getrandom(&mut registers.account_incarnation)
            .map_err(|error| RowsError::Storage(error.to_string()))?;
        page.apply(&[rows_sql::Effect::UpdateRegisters(registers.clone())])?;
    }
    Ok(registers.account_incarnation)
}

/// Refuses row work for a request admitted under an earlier enrollment of
/// this account id. A purge erases the account rows, and a later genesis for
/// the same id mints a new incarnation, so a request still awaiting R2 or the
/// session object across that purge sees a different (or, before genesis, a
/// zero) incarnation here. Its rows describe the earlier enrollment and must
/// not replace the new enrollment's protection.
fn require_admitted_incarnation(
    rows: &impl AccountRows,
    admitted: [u8; 16],
    code: &str,
) -> std::result::Result<(), RowsError> {
    if admitted == [0; 16] || rows.registers()?.account_incarnation != admitted {
        return Err(RowsError::Conflict(code.into()));
    }
    Ok(())
}

/// Promotes the forwarded candidate in the holder's settlement hold after the
/// session object accepted it (answered 200). `incarnation` is the account
/// incarnation the hold was prepared under. A purge and a new genesis for this
/// account id can complete while the forward is awaited; a hold read now then
/// belongs to the new enrollment, and `resolve` would drop its tokens because
/// they match neither this candidate nor its sequence. So the request is
/// refused unless the account is still the enrollment that prepared the hold.
fn promote_forwarded_hold<S: AccountRows>(
    page: &mut S,
    incarnation: [u8; 16],
    session_ref: &[u8; 16],
    holder: &[u8; 16],
    candidate: (u64, [u8; 32]),
) -> std::result::Result<(), RowsError> {
    require_admitted_incarnation(&*page, incarnation, "session_hold_incarnation_mismatch")?;
    if let Some(mut hold) = page.session_settle_hold(session_ref, holder)? {
        let before = hold.clone();
        hold.resolve(session_ref, Some(candidate))?;
        let effects = rows_sql::replace_session_settle_hold(&*page, Some(&before), hold)?;
        page.apply(&effects)?;
    }
    Ok(())
}

/// Applies the session object's answer to a `cancel_candidate` for the
/// holder's provisional candidate, before a different candidate is prepared.
/// `current` is the hold as read before the cancellation was forwarded, and
/// `incarnation` the account incarnation it was read under. The hold must
/// still be exactly that snapshot, or another request changed it meanwhile.
/// The incarnation check is needed as well: a purge and a new genesis for
/// this account id can complete while the cancellation is awaited, and the
/// new enrollment can hold a byte-identical hold (the same candidate, and
/// the candidate generation counter starts again after purge). The answer
/// describes the earlier enrollment and must not change that hold.
fn resolve_cancelled_candidate<S: AccountRows>(
    page: &mut S,
    incarnation: [u8; 16],
    session_ref: &[u8; 16],
    holder: &[u8; 16],
    current: Option<&rows_sql::SessionSettleHold>,
    cancelled_candidate: (u64, [u8; 32]),
    outcome: &str,
) -> std::result::Result<(), RowsError> {
    require_admitted_incarnation(&*page, incarnation, "session_hold_incarnation_mismatch")?;
    let mut hold = page
        .session_settle_hold(session_ref, holder)?
        .ok_or_else(|| RowsError::Conflict("session_hold_head_unresolved".into()))?;
    if Some(&hold) != current {
        return Err(RowsError::Conflict("session_hold_head_unresolved".into()));
    }
    let before = hold.clone();
    if outcome == "committed" {
        hold.resolve(session_ref, Some(cancelled_candidate))?;
    } else {
        // The session transaction either occupied the sequence or fenced
        // this exact candidate against late delivery.
        hold.provisional = None;
    }
    if outcome == "cancelled" {
        // Fenced before it could commit: no reader saw a head naming its
        // roots. "superseded" proves less, since the head may have moved past
        // this candidate after it committed.
        return page.apply(&[rows_sql::Effect::SetSessionSettleHold(hold)]);
    }
    let effects = rows_sql::replace_session_settle_hold(&*page, Some(&before), hold)?;
    page.apply(&effects)
}

/// Releases the forwarded candidate from the holder's settlement hold after
/// the session object refused it, when the refusal proves it can never commit
/// (see `clear_refused_session_hold`). Bound to the enrollment that prepared
/// the hold, as `promote_forwarded_hold` is, so a refusal that arrives after a
/// purge and a new genesis never changes the new enrollment's hold.
fn release_refused_hold<S: AccountRows>(
    page: &mut S,
    incarnation: [u8; 16],
    session_ref: &[u8; 16],
    holder: &[u8; 16],
    candidate: (u64, [u8; 32]),
    head: Option<(u64, [u8; 32])>,
    cancelled: bool,
) -> std::result::Result<(), RowsError> {
    require_admitted_incarnation(&*page, incarnation, "session_hold_incarnation_mismatch")?;
    let effects = rows_sql::clear_refused_session_hold(
        &*page,
        session_ref,
        holder,
        candidate,
        head,
        cancelled,
    )?;
    page.apply(&effects)
}

/// Records one roots attestation: a device's report of the objects its session
/// still needs. Before this runs, the route issues an R2 HEAD request per root
/// to confirm the stored bytes match. Those requests are awaits, during which
/// other requests (even a purge) can run, so this transaction re-checks
/// everything they relied on against the rows as they are now:
/// - the account is still the enrollment that admitted the request;
/// - the device is still on the roster;
/// - every named index is still recorded;
/// - the delete executor has not claimed or deleted a root meanwhile
///   (refused rather than resurrected).
///
/// Returns the id whose R2 bytes did not match, if any; nothing is recorded
/// in that case.
#[allow(clippy::too_many_arguments)]
fn commit_roots_attestation<S: AccountRows>(
    page: &mut S,
    admitted_incarnation: [u8; 16],
    session_ref: &[u8; 16],
    device: &[u8; 16],
    attest_roots: &[[u8; 16]],
    attest_indexes: &[[u8; 16]],
    heads: &[rows_sql::SessionSettleHead],
    token_seq: u64,
    byte_refusal: Option<[u8; 16]>,
) -> std::result::Result<Option<[u8; 16]>, RowsError> {
    require_admitted_incarnation(
        &*page,
        admitted_incarnation,
        "session_attestation_incarnation_mismatch",
    )?;
    require_enrolled(&*page, device)?;
    require_recorded_indexes(&*page, attest_indexes)?;
    if byte_refusal.is_some() {
        // Missing bytes may mean the object was deleted while the R2 HEAD
        // check was waiting. Check the object rows first: a deleted root must
        // be reported as a deletion, so the device rebuilds its session from
        // local records once, instead of retrying an object that is gone.
        rows_sql::reclamation_tasks::session_roots_attest_effects(
            &*page,
            session_ref,
            device,
            attest_roots,
            token_seq,
        )?;
        return Ok(byte_refusal);
    }
    let effects = attest_effects(&*page, session_ref, device, attest_roots, heads, token_seq)?;
    page.apply(&effects)?;
    Ok(None)
}

fn attest_effects<S: AccountRows>(
    rows: &S,
    session_ref: &[u8; 16],
    device: &[u8; 16],
    roots: &[[u8; 16]],
    heads: &[rows_sql::SessionSettleHead],
    token_seq: u64,
) -> std::result::Result<Vec<rows_sql::Effect>, RowsError> {
    let root_effects = rows_sql::reclamation_tasks::session_roots_attest_effects(
        rows,
        session_ref,
        device,
        roots,
        token_seq,
    )?;
    let (mut effects, report) = rows_sql::session_settle_for_attestation(
        rows,
        session_ref,
        device,
        roots,
        heads,
        rows.request_time(),
    )?;
    if let Some(refusal) = report.refused.first() {
        return Err(RowsError::Conflict(refusal.code.clone()));
    }
    effects.extend(root_effects);
    Ok(effects)
}

fn require_recorded_indexes<S: AccountRows>(
    rows: &S,
    ids: &[[u8; 16]],
) -> std::result::Result<(), RowsError> {
    check_recorded_index_batches(ids, |keyed| {
        rows.index_registrations(keyed).map(|rows| {
            rows.into_iter()
                .map(|row| row.is_some_and(|row| row.finalized))
                .collect()
        })
    })
}

fn check_recorded_index_batches(
    ids: &[[u8; 16]],
    mut fetch: impl FnMut(&rows_sql::IdSet<256>) -> std::result::Result<Vec<bool>, RowsError>,
) -> std::result::Result<(), RowsError> {
    if ids.len() > engram_core::cloud::token::MAX_PROTECTED_UNION {
        return Err(RowsError::InvalidInput("index_ids_cap_exceeded".into()));
    }
    for chunk in ids.chunks(rows_sql::SQL_BIND_PARAM_CAP) {
        let keyed = rows_sql::IdSet::<256>::new(chunk.to_vec())?;
        for finalized in fetch(&keyed)? {
            if !finalized {
                return Err(RowsError::Conflict("index_membership_unrecorded".into()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rows_sql::{
        Effect, IndexLevel, IndexRegistration, MemRows, ObjectState, SessionProvenance,
        SignedIndexDeclaration,
    };

    #[test]
    fn attestation_expired_and_superseded_claims_use_deletion_family_refusal() {
        for (generation, now, expected) in [
            (1, 1000, "claim_expired"),
            (2, 1, "claim_generation_superseded"),
        ] {
            let mut rows = MemRows::default();
            let mut registers = rows.registers().unwrap();
            registers.account_generation = generation;
            rows.apply(&[
                Effect::UpdateRegisters(registers),
                Effect::InsertObject(claim(10, 1, 1000)),
            ])
            .unwrap();
            rows.request_now = now;
            let Err(RowsError::Conflict(code)) =
                attest_effects(&rows, &[2; 16], &[9; 16], &[[10; 16]], &[], 0)
            else {
                panic!("attestation must refuse revoked claim");
            };
            assert_eq!(code, expected);
            assert!(
                deletion_family_refusal(&code),
                "revoked attestation must map to session_root_delete_pending"
            );
            assert!(rows.session_roots(&[2; 16], &[9; 16]).unwrap().is_none());
        }
        assert!(!deletion_family_refusal("upload_unverified"));
    }

    #[test]
    fn attestation_admitted_before_purge_cannot_replace_reenrolled_roots() {
        const ACCOUNT: [u8; 16] = [3; 16];
        const SESSION: [u8; 16] = [2; 16];
        const DEVICE: [u8; 16] = [5; 16];
        const OLD: [u8; 16] = [0x31; 16];
        const NEW: [u8; 16] = [0x32; 16];
        fn live(id: [u8; 16]) -> Effect {
            let mut object = claim(id[0], 1, 1000);
            object.state = ObjectState::Live;
            Effect::InsertObject(object)
        }
        fn genesis<R: AccountRows>(rows: &mut R) -> [u8; 16] {
            let effects =
                super::super::lifecycle_routes::genesis_effects_for_test(&*rows, ACCOUNT, DEVICE);
            rows.apply(&effects).unwrap();
            let incarnation = rows.registers().unwrap().account_incarnation;
            assert_ne!(incarnation, [0; 16], "genesis must mint an incarnation");
            incarnation
        }
        fn attest<R: AccountRows>(
            rows: &mut R,
            admitted: [u8; 16],
            roots: &[[u8; 16]],
            token_seq: u64,
        ) -> std::result::Result<Option<[u8; 16]>, RowsError> {
            commit_roots_attestation(
                rows,
                admitted,
                &SESSION,
                &DEVICE,
                roots,
                &[],
                &[],
                token_seq,
                None,
            )
        }
        fn roots<R: AccountRows>(rows: &R) -> Option<Vec<[u8; 16]>> {
            rows.session_roots(&SESSION, &DEVICE)
                .unwrap()
                .map(|row| row.roots)
        }
        fn check<R: AccountRows>(rows: &mut R, mut purge: impl FnMut(&mut R)) {
            let first = genesis(rows);
            rows.apply(&[live(OLD)]).unwrap();
            assert_eq!(attest(rows, first, &[OLD], 1), Ok(None));
            let hold =
                rows_sql::prepare_session_settle_hold(&*rows, SESSION, DEVICE, 2, [1; 32], &[OLD])
                    .unwrap();
            rows.apply(&hold).unwrap();
            // A second attestation of OLD is admitted under this enrollment and
            // then waits for its R2 HEAD requests (byte checks) while the
            // account is purged.
            let admitted = rows.registers().unwrap().account_incarnation;
            purge(rows);
            // The purge leaves nothing of the first enrollment: no incarnation,
            // roots, attestation sequence, settlement hold or candidate counter.
            assert_eq!(rows.registers().unwrap().account_incarnation, [0; 16]);
            assert_eq!(roots(&*rows), None);
            assert_eq!(rows.session_attested_seq(&SESSION, &DEVICE).unwrap(), None);
            assert_eq!(rows.session_settle_hold(&SESSION, &DEVICE).unwrap(), None);
            assert_eq!(rows.session_candidate_generation(&SESSION).unwrap(), 0);
            assert!(!rows.session_hold_protected(&OLD).unwrap());
            assert!(
                matches!(attest(rows, admitted, &[OLD], 7), Err(RowsError::Conflict(code)) if code == "session_attestation_incarnation_mismatch"),
                "an attestation must not apply to a purged account"
            );
            // The same id is enrolled again with the same device, which uploads
            // OLD's id again beside a new object and attests only the new one.
            let second = genesis(rows);
            assert_ne!(
                second, first,
                "every enrollment must mint a new incarnation"
            );
            rows.apply(&[live(OLD), live(NEW)]).unwrap();
            assert_eq!(attest(rows, second, &[NEW], 1), Ok(None));
            // Apart from its enrollment, the waiting request is admissible: it
            // names an object of this session at a newer sequence.
            assert!(attest_effects(&*rows, &SESSION, &DEVICE, &[OLD], &[], 7).is_ok());
            assert!(
                matches!(attest(rows, admitted, &[OLD], 7), Err(RowsError::Conflict(code)) if code == "session_attestation_incarnation_mismatch"),
                "an attestation admitted before purge must not replace the new enrollment's roots"
            );
            assert_eq!(roots(&*rows), Some(vec![NEW]));
            assert!(rows.session_root_protected(&NEW).unwrap());
            assert!(!rows.session_root_protected(&OLD).unwrap());
            assert!(
                matches!(attest(rows, [0; 16], &[OLD], 8), Err(RowsError::Conflict(code)) if code == "session_attestation_incarnation_mismatch"),
                "a zero incarnation never authorizes an attestation"
            );
            // Enrollment is checked in the same transaction, not only when the
            // request arrives.
            rows.apply(&[Effect::UpdateRoster(rows_sql::RosterState {
                devices: Vec::new(),
            })])
            .unwrap();
            assert!(
                matches!(attest(rows, second, &[OLD], 9), Err(RowsError::Conflict(code)) if code == "device_not_enrolled"),
                "a device removed while the request waited must not attest"
            );
            assert_eq!(roots(&*rows), Some(vec![NEW]));
        }
        let mut mem = MemRows::new();
        mem.request_now = 10;
        check(&mut mem, |rows| {
            *rows = MemRows::new();
            rows.request_now = 10;
        });
        let (backend, _) = crate::session_sql_state::sql_fact_row_tests::sql_rows();
        let counters = rows_sql::RequestCounters::new(std::sync::Arc::new(
            rows_sql::InstanceGauge::new("attestation".into()),
        ));
        let mut sql = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
            .with_request_time(10);
        sql.prepare_publish_schema().unwrap();
        check(&mut sql, |rows| {
            let mut progress = rows_sql::purge_rows::WipeProgress::default();
            while !progress.sql_done {
                rows_sql::purge_rows::wipe_sql_page(rows, &mut progress).unwrap();
            }
        });
    }

    #[test]
    fn forwarded_hold_updates_before_purge_cannot_change_reenrolled_hold() {
        const ACCOUNT: [u8; 16] = [3; 16];
        const SESSION: [u8; 16] = [2; 16];
        const HOLDER: [u8; 16] = [5; 16];
        const X: [u8; 16] = [0x41; 16];
        const Y: [u8; 16] = [0x42; 16];
        fn live(id: [u8; 16]) -> Effect {
            let mut object = claim(id[0], 1, 1000);
            object.state = ObjectState::Live;
            Effect::InsertObject(object)
        }
        fn genesis<R: AccountRows>(rows: &mut R) -> [u8; 16] {
            let effects =
                super::super::lifecycle_routes::genesis_effects_for_test(&*rows, ACCOUNT, HOLDER);
            rows.apply(&effects).unwrap();
            rows.registers().unwrap().account_incarnation
        }
        fn prepare<R: AccountRows>(rows: &mut R, candidate: (u64, [u8; 32]), ids: &[[u8; 16]]) {
            let effects = rows_sql::prepare_session_settle_hold(
                &*rows,
                SESSION,
                HOLDER,
                candidate.0,
                candidate.1,
                ids,
            )
            .unwrap();
            rows.apply(&effects).unwrap();
        }
        fn mismatch(result: std::result::Result<(), RowsError>) -> bool {
            matches!(result, Err(RowsError::Conflict(code)) if code == "session_hold_incarnation_mismatch")
        }
        fn check<R: AccountRows>(
            rows: &mut R,
            mut purge: impl FnMut(&mut R),
            snapshot: impl Fn(&R) -> String,
        ) {
            // Account A records a deletion hold for a token update and
            // forwards it to the session object; the reply is still pending.
            let first = genesis(rows);
            rows.apply(&[live(X)]).unwrap();
            let stale = (5, [1; 32]);
            prepare(rows, stale, &[X]);
            purge(rows);
            // A is purged and re-created as account B with the same account
            // id, session and holder. B has one committed token update and one
            // forwarded update whose reply is still pending.
            let second = genesis(rows);
            assert_ne!(second, first);
            rows.apply(&[live(X), live(Y)]).unwrap();
            prepare(rows, (1, [2; 32]), &[X]);
            promote_forwarded_hold(rows, second, &SESSION, &HOLDER, (1, [2; 32])).unwrap();
            let pending = (2, [3; 32]);
            prepare(rows, pending, &[X, Y]);
            let hold = rows
                .session_settle_hold(&SESSION, &HOLDER)
                .unwrap()
                .unwrap();
            assert!(hold.committed.is_some() && hold.provisional.is_some());
            let before = snapshot(rows);

            // Without the binding, promoting A's candidate would drop both of
            // B's tokens: they match neither its digest nor its sequence.
            let mut unbound = hold.clone();
            unbound.resolve(&SESSION, Some(stale)).unwrap();
            assert!(unbound.committed.is_none() && unbound.provisional.is_none());
            assert!(
                mismatch(promote_forwarded_hold(
                    rows, first, &SESSION, &HOLDER, stale
                )),
                "a promotion forwarded before purge must not touch the new enrollment's hold"
            );
            assert_eq!(snapshot(rows), before);

            // A durable cancellation for a candidate identical to B's pending
            // forward would release it if it were not bound to enrollment A.
            assert!(!rows_sql::clear_refused_session_hold(
                &*rows, &SESSION, &HOLDER, pending, None, true
            )
            .unwrap()
            .is_empty());
            assert!(
                mismatch(release_refused_hold(
                    rows, first, &SESSION, &HOLDER, pending, None, true
                )),
                "a refusal forwarded before purge must not touch the new enrollment's hold"
            );
            assert_eq!(snapshot(rows), before);
            assert_eq!(
                rows.session_settle_hold(&SESSION, &HOLDER).unwrap(),
                Some(hold)
            );
            for id in [X, Y] {
                assert!(rows.session_hold_protected(&id).unwrap());
            }
        }
        let mut mem = MemRows::new();
        mem.request_now = 10;
        check(
            &mut mem,
            |rows| {
                *rows = MemRows::new();
                rows.request_now = 10;
            },
            |rows| format!("{:?}", rows.session_settle_hold(&SESSION, &HOLDER).unwrap()),
        );
        let (backend, _) = crate::session_sql_state::sql_fact_row_tests::sql_rows();
        let counters = rows_sql::RequestCounters::new(std::sync::Arc::new(
            rows_sql::InstanceGauge::new("forwarded-hold".into()),
        ));
        let mut sql = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
            .with_request_time(10);
        sql.prepare_publish_schema().unwrap();
        check(
            &mut sql,
            |rows| {
                let mut progress = rows_sql::purge_rows::WipeProgress::default();
                while !progress.sql_done {
                    rows_sql::purge_rows::wipe_sql_page(rows, &mut progress).unwrap();
                }
            },
            // The stored rows themselves: the hold value and its root rows.
            |rows| {
                [
                    "SELECT session_ref, holder, value FROM v2_session_hold_sets ORDER BY session_ref, holder",
                    "SELECT session_ref, holder, object_id FROM v2_session_hold_roots ORDER BY session_ref, holder, object_id",
                ]
                .iter()
                .map(|sql| {
                    rows.counting()
                        .query_typed::<serde_json::Value>(sql, &[])
                        .unwrap()
                        .iter()
                        .map(|row| serde_json::Value::clone(row).to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .collect::<Vec<_>>()
                .join("\n--\n")
            },
        );
    }

    #[test]
    fn cancellation_and_forwards_before_purge_cannot_reach_reenrolled_account() {
        const ACCOUNT: [u8; 16] = [3; 16];
        const SESSION: [u8; 16] = [2; 16];
        const HOLDER: [u8; 16] = [5; 16];
        const X: [u8; 16] = [0x41; 16];
        fn live(id: [u8; 16]) -> Effect {
            let mut object = claim(id[0], 1, 1000);
            object.state = ObjectState::Live;
            Effect::InsertObject(object)
        }
        fn genesis<R: AccountRows>(rows: &mut R) -> [u8; 16] {
            let effects =
                super::super::lifecycle_routes::genesis_effects_for_test(&*rows, ACCOUNT, HOLDER);
            rows.apply(&effects).unwrap();
            rows.registers().unwrap().account_incarnation
        }
        fn prepare<R: AccountRows>(rows: &mut R, candidate: (u64, [u8; 32])) {
            let effects = rows_sql::prepare_session_settle_hold(
                &*rows,
                SESSION,
                HOLDER,
                candidate.0,
                candidate.1,
                &[X],
            )
            .unwrap();
            rows.apply(&effects).unwrap();
        }
        fn mismatch<T>(result: std::result::Result<T, RowsError>) -> bool {
            matches!(result, Err(RowsError::Conflict(code)) if code == "session_hold_incarnation_mismatch")
        }
        fn cancellation<R: AccountRows>(rows: &mut R, mut purge: impl FnMut(&mut R)) {
            // Account A holds a provisional candidate. A token CAS for a
            // different candidate reads that hold and forwards
            // cancel_candidate; the reply is still pending.
            let first = genesis(rows);
            rows.apply(&[live(X)]).unwrap();
            let candidate = (5, [1; 32]);
            prepare(rows, candidate);
            let snapshot = rows.session_settle_hold(&SESSION, &HOLDER).unwrap();
            purge(rows);
            // A is purged and re-created as B, which prepares the same
            // candidate. The candidate generation counter starts again, so
            // B's hold is byte-identical to the snapshot A's request took.
            let second = genesis(rows);
            assert_ne!(second, first);
            rows.apply(&[live(X)]).unwrap();
            prepare(rows, candidate);
            let hold = rows.session_settle_hold(&SESSION, &HOLDER).unwrap();
            assert_eq!(hold, snapshot, "the hold comparison cannot tell A from B");
            assert!(
                mismatch(resolve_cancelled_candidate(
                    rows,
                    first,
                    &SESSION,
                    &HOLDER,
                    snapshot.as_ref(),
                    candidate,
                    "cancelled",
                )),
                "a cancellation forwarded before purge must not release the new enrollment's candidate"
            );
            assert_eq!(rows.session_settle_hold(&SESSION, &HOLDER).unwrap(), hold);
            assert!(rows.session_hold_protected(&X).unwrap());
            // The same answer under B's own incarnation applies.
            resolve_cancelled_candidate(
                rows,
                second,
                &SESSION,
                &HOLDER,
                hold.as_ref(),
                candidate,
                "cancelled",
            )
            .unwrap();
            assert!(rows
                .session_settle_hold(&SESSION, &HOLDER)
                .unwrap()
                .is_some_and(|hold| hold.provisional.is_none()));
        }
        fn sql() -> rows_sql::SqlRows<crate::session_sql_state::sql_fact_row_tests::Sqlite> {
            let (backend, _) = crate::session_sql_state::sql_fact_row_tests::sql_rows();
            let counters = rows_sql::RequestCounters::new(std::sync::Arc::new(
                rows_sql::InstanceGauge::new("cancellation-incarnation".into()),
            ));
            let sql = rows_sql::SqlRows::new(rows_sql::CountingSql::new(backend, counters))
                .with_request_time(10);
            sql.prepare_publish_schema().unwrap();
            sql
        }
        fn wipe<B: rows_sql::SqlBackend>(rows: &mut rows_sql::SqlRows<B>) {
            let mut progress = rows_sql::purge_rows::WipeProgress::default();
            while !progress.sql_done {
                rows_sql::purge_rows::wipe_sql_page(rows, &mut progress).unwrap();
            }
        }

        let mut mem = MemRows::new();
        mem.request_now = 10;
        cancellation(&mut mem, |rows| {
            *rows = MemRows::new();
            rows.request_now = 10;
        });
        cancellation(&mut sql(), wipe);

        // A forward prepared under A reaches the account again after A was
        // purged and re-created as B. It is refused before it is forwarded or
        // recorded. The purge fence and the session registry exist only in
        // the SQL rows, so this part has no in-memory counterpart.
        let mut rows = sql();
        let first = genesis(&mut rows);
        wipe(&mut rows);
        let second = genesis(&mut rows);
        assert!(
            mismatch(admit_forward(
                &mut rows,
                &SESSION,
                (first, "session_hold_incarnation_mismatch"),
            )),
            "a forward prepared before purge must not reach the new enrollment's session store"
        );
        let recorded = |rows: &rows_sql::SqlRows<_>| {
            rows.counting()
                .query_typed::<serde_json::Value>("SELECT session_ref FROM v2_session_objects", &[])
                .map_or(0, |found| found.len())
        };
        assert_eq!(recorded(&rows), 0, "a refused forward records no session");
        admit_forward(
            &mut rows,
            &SESSION,
            (second, "session_hold_incarnation_mismatch"),
        )
        .unwrap();
        assert_eq!(recorded(&rows), 1);

        // Lease, read, outbox and index forwards are bound to the incarnation
        // their admission returned, so one admitted before a purge and a new
        // genesis is refused the same way.
        let mut rows = sql();
        let first = genesis(&mut rows);
        let admitted = admit_session_request(&mut rows, &SESSION).unwrap();
        assert_eq!(admitted, first);
        wipe(&mut rows);
        assert!(
            matches!(admit_session_request(&mut rows, &SESSION), Err(RowsError::NotFound(code)) if code == "account_not_found"),
            "a request admitted after purge removed the account must not record a session"
        );
        let second = genesis(&mut rows);
        assert!(
            matches!(
                admit_forward(&mut rows, &SESSION, (admitted, "session_forward_incarnation_mismatch")),
                Err(RowsError::Conflict(code)) if code == "session_forward_incarnation_mismatch"
            ),
            "a forward admitted before purge must not reach the new enrollment's session store"
        );
        assert_eq!(admit_session_request(&mut rows, &SESSION), Ok(second));
        // An account created before incarnations existed is given one at
        // admission, and keeps it.
        let mut registers = rows.registers().unwrap();
        registers.account_incarnation = [0; 16];
        rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
        let minted = admit_session_request(&mut rows, &SESSION).unwrap();
        assert_ne!(minted, [0; 16]);
        assert_eq!(rows.registers().unwrap().account_incarnation, minted);
        assert_eq!(admit_session_request(&mut rows, &SESSION), Ok(minted));
    }

    #[test]
    fn recorded_index_checks_use_bounded_keyed_reads() {
        let ids = (0u64..181)
            .map(|seq| {
                let mut id = [0; 16];
                id[..8].copy_from_slice(&seq.to_le_bytes());
                id
            })
            .collect::<Vec<_>>();
        let mut calls = Vec::new();
        check_recorded_index_batches(&ids, |set| {
            calls.push(set.as_slice().len());
            Ok(vec![true; set.as_slice().len()])
        })
        .unwrap();
        assert_eq!(calls, vec![90, 90, 1]);
    }

    #[test]
    #[ignore = "starts the real Worker runtime; run explicitly after npm ci"]
    fn real_worker_index_registration_device_fences_and_chunk_retry() {
        use ed25519_dalek::Signer;
        use engram_worker_harness::{V2Credential, WorkerHarness};
        let Some(runtime) = engram_worker_harness::runtime_or_skip() else {
            return;
        };
        let harness = WorkerHarness::start(runtime, &[]).unwrap();
        let account = [0x81; 16];
        let device = ed25519_dalek::SigningKey::from_bytes(&[0x82; 32]);
        let pseudonym =
            engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &device,
            engram_core::control::RecordBody::Genesis {
                account_id: account,
                keyset_id: [0x83; 16],
                device_pseudonym: pseudonym,
                recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[0x84; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [0x85; 32],
                wrapper_locator: [0x86; 32],
                ts: 1,
            },
        );
        let head = engram_core::control::record_hash(&record);
        let mut client = harness.client_for_account(account).unwrap();
        let genesis = client.post_v2(account, "lifecycle", &serde_json::json!({"operation":"genesis_create", "account_generation":1, "quota_bytes":1000000, "control_head":head, "control_record":engram_core::control::record_to_bytes(&record), "device":pseudonym}), V2Credential::AccountJwt).unwrap();
        assert_eq!(genesis.status, 200, "{}", genesis.text());
        client.mint_worker_token(account, &device, head, 1).unwrap();
        let session = [2; 16];
        let index = [3; 16];
        let route = format!("session-index/{}/{}/declare", hex(&session), hex(&index));
        let children: Vec<_> = (0..31)
            .map(|n| rows_sql::IndexChild {
                child_id: [n; 16],
                kind: rows_sql::IndexChildKind::Slab,
            })
            .collect();
        let mut hash = blake3::Hasher::new();
        for child in &children {
            hash.update(&child.child_id);
        }
        let mut declaration = SignedIndexDeclaration {
            registration: IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: index,
                level: IndexLevel::Leaf,
                child_count: 31,
                set_digest: *hash.finalize().as_bytes(),
                finalized: false,
            },
            signer_pubkey: device.verifying_key().to_bytes(),
            signature: [0; 64],
        };
        declaration.signature = device
            .sign(&declaration.signing_bytes(&account, &session))
            .to_bytes();
        let denied = client
            .post_v2_bytes(
                account,
                &route,
                declaration.encode(),
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(denied.status, 403);
        assert_eq!(denied.json().unwrap()["code"], "device_token_required");
        let url = format!("{}/a/{}/{}", harness.base_url(), hex(&account), route);
        let http = reqwest::blocking::Client::new();
        let denied = http.post(&url).body(declaration.encode()).send().unwrap();
        assert_eq!(denied.status().as_u16(), 401);
        let denied = http
            .post(&url)
            .bearer_auth(client.worker_token().unwrap())
            .header("transfer-encoding", "chunked")
            .body(reqwest::blocking::Body::new(std::io::Cursor::new(
                declaration.encode(),
            )))
            .send()
            .unwrap();
        assert_eq!(denied.status().as_u16(), 411);
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x87; 32]);
        let mut unbound = declaration.clone();
        unbound.signer_pubkey = stranger.verifying_key().to_bytes();
        unbound.signature = stranger
            .sign(&unbound.signing_bytes(&account, &session))
            .to_bytes();
        let denied = client
            .post_v2_bytes(account, &route, unbound.encode(), V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(denied.status, 403);
        assert_eq!(denied.json().unwrap()["code"], "device_not_enrolled");
        let oversized = client
            .post_v2_bytes(account, &route, vec![0; 511], V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(oversized.status, 413);
        let mut invalid = declaration.encode();
        invalid[100] ^= 1;
        let denied = client
            .post_v2_bytes(account, &route, invalid, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(denied.status, 403);
        assert_eq!(denied.json().unwrap()["code"], "index_signature_invalid");
        for _ in 0..2 {
            let response = client
                .post_v2_bytes(
                    account,
                    &route,
                    declaration.encode(),
                    V2Credential::WorkerToken,
                )
                .unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
            assert_eq!(response.json().unwrap()["applied"], true);
        }
        let chunk_route = route.replace("/declare", "/chunk");
        let final_route = route.replace("/declare", "/finalize");
        let response = client
            .post_v2_bytes(
                account,
                &chunk_route,
                rows_sql::encode_index_chunk(&children[..30]).unwrap(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        let incomplete = client
            .post_v2_bytes(
                account,
                &final_route,
                rows_sql::encode_index_finalize(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(incomplete.status, 409, "{}", incomplete.text());
        let response = client
            .post_v2_bytes(
                account,
                &chunk_route,
                rows_sql::encode_index_chunk(&children[30..]).unwrap(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        for _ in 0..2 {
            let response = client
                .post_v2_bytes(
                    account,
                    &final_route,
                    rows_sql::encode_index_finalize(),
                    V2Credential::WorkerToken,
                )
                .unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
            assert_eq!(response.json().unwrap()["applied"], true);
        }
        let response = client
            .post_v2_bytes(
                account,
                &route,
                declaration.encode(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        let response = client
            .post_v2_bytes(
                account,
                &chunk_route,
                rows_sql::encode_index_chunk(&children[..30]).unwrap(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        // An earlier partial chunk can contain the wrong id. A completing
        // chunk proves the mismatch and must clear that partial poison before
        // refusing, so a complete upload retry under the same declaration works.
        let recovery_index = [44; 16];
        let correct = [
            rows_sql::IndexChild {
                child_id: [45; 16],
                kind: rows_sql::IndexChildKind::Slab,
            },
            rows_sql::IndexChild {
                child_id: [46; 16],
                kind: rows_sql::IndexChildKind::Slab,
            },
        ];
        let mut hash = blake3::Hasher::new();
        for child in &correct {
            hash.update(&child.child_id);
        }
        let mut recovery = declaration.clone();
        recovery.registration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: recovery_index,
            level: IndexLevel::Leaf,
            child_count: 2,
            set_digest: *hash.finalize().as_bytes(),
            finalized: false,
        };
        recovery.signature = device
            .sign(&recovery.signing_bytes(&account, &session))
            .to_bytes();
        let recovery_route = format!(
            "session-index/{}/{}/declare",
            hex(&session),
            hex(&recovery_index)
        );
        let response = client
            .post_v2_bytes(
                account,
                &recovery_route,
                recovery.encode(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        let chunks = recovery_route.replace("/declare", "/chunk");
        let finish = recovery_route.replace("/declare", "/finalize");
        let poison = [rows_sql::IndexChild {
            child_id: [47; 16],
            kind: rows_sql::IndexChildKind::Slab,
        }];
        let response = client
            .post_v2_bytes(
                account,
                &chunks,
                rows_sql::encode_index_chunk(&poison).unwrap(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        let response = client
            .post_v2_bytes(
                account,
                &chunks,
                rows_sql::encode_index_chunk(&correct[..1]).unwrap(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 409, "{}", response.text());
        assert_eq!(response.json().unwrap()["code"], "index_children_mismatch");
        let response = client
            .post_v2_bytes(
                account,
                &finish,
                rows_sql::encode_index_finalize(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 409, "{}", response.text());
        for child in correct {
            let response = client
                .post_v2_bytes(
                    account,
                    &chunks,
                    rows_sql::encode_index_chunk(&[child]).unwrap(),
                    V2Credential::WorkerToken,
                )
                .unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
        }
        let response = client
            .post_v2_bytes(
                account,
                &finish,
                rows_sql::encode_index_finalize(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let expiry = now + 600_000;
        let denied = client.post_v2(account, "session", &serde_json::json!({"operation":"session_claim_batch", "claim":claim(39, 1, expiry)}), V2Credential::WorkerToken).unwrap();
        assert_eq!(denied.status, 400, "{}", denied.text());
        assert_eq!(denied.json().unwrap()["code"], "malformed_session_request");
        let mut second = claim(41, 2, expiry + 100);
        {
            let p = second.session_provenance.as_mut().unwrap();
            p.first_seq = 3;
            p.last_seq = 4;
            p.key_epoch = 1;
        }
        let response = client.post_v2(account, "session", &serde_json::json!({"operation":"session_claim_batch", "claims":[engram_core::cloud::rows::SessionClaimWire::try_from(claim(40, 1, expiry)).unwrap(), engram_core::cloud::rows::SessionClaimWire::try_from(second.clone()).unwrap()]}), V2Credential::WorkerToken).unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        let mut too_large = claim(43, 3, expiry);
        too_large.wire_len = 2_000_000;
        let response = client.post_v2(account, "session", &serde_json::json!({"operation":"session_claim_batch", "claims":[engram_core::cloud::rows::SessionClaimWire::try_from(claim(42, 3, expiry)).unwrap(), engram_core::cloud::rows::SessionClaimWire::try_from(too_large).unwrap()]}), V2Credential::WorkerToken).unwrap();
        assert_eq!(response.status, 409, "{}", response.text());
        assert_eq!(response.json().unwrap()["code"], "storage_ceiling_exceeded");
        let mut after_rollback = claim(42, 3, expiry);
        after_rollback.wire_b3 = [99; 32];
        let response = client
            .post_v2(
                account,
                "session",
                &serde_json::json!({"operation":"session_claim_batch", "claims":[engram_core::cloud::rows::SessionClaimWire::try_from(after_rollback).unwrap()]}),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        second.claim_expiry = Some(expiry + 101);
        let response = client.post_v2(account, "session", &serde_json::json!({"operation":"session_claim_batch", "claims":[engram_core::cloud::rows::SessionClaimWire::try_from(claim(40, 1, expiry + 1)).unwrap(), engram_core::cloud::rows::SessionClaimWire::try_from(second).unwrap()]}), V2Credential::WorkerToken).unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
    }

    #[test]
    fn declaration_signature_binds_each_field_and_current_roster() {
        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut declaration = SignedIndexDeclaration {
            registration: IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: [3; 16],
                level: IndexLevel::Leaf,
                child_count: 31,
                set_digest: [4; 32],
                finalized: false,
            },
            signer_pubkey: key.verifying_key().to_bytes(),
            signature: [0; 64],
        };
        let account = [1; 16];
        let session = [2; 16];
        let device = [9; 16];
        declaration.signature = key
            .sign(&declaration.signing_bytes(&account, &session))
            .to_bytes();
        assert_eq!(
            verify_index_declaration(&declaration, &account, &session, device, Some(device)),
            Ok(())
        );
        assert_eq!(
            verify_index_declaration(&declaration, &account, &session, device, None),
            Err("device_not_enrolled")
        );
        assert_eq!(
            verify_index_declaration(&declaration, &account, &session, [8; 16], Some(device)),
            Err("session_device_mismatch")
        );
        for field in 0..6 {
            let mut changed = declaration.clone();
            let mut a = account;
            let mut s = session;
            match field {
                0 => a[0] ^= 1,
                1 => s[0] ^= 1,
                2 => changed.registration.index_id[0] ^= 1,
                3 => changed.registration.level = IndexLevel::Super,
                4 => changed.registration.child_count += 1,
                _ => changed.registration.set_digest[0] ^= 1,
            }
            assert_eq!(
                verify_index_declaration(&changed, &a, &s, device, Some(device)),
                Err("index_signature_invalid")
            );
        }
    }

    fn claim(id: u8, seq: u64, expiry: u64) -> ObjectRow {
        ObjectRow {
            object_id: [id; 16],
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            state: ObjectState::Claimed,
            wire_len: 100,
            wire_b3: [id; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: Some(SessionProvenance {
                session_ref: [2; 16],
                claim_seq: seq,
                first_seq: 1,
                last_seq: 2,
                account_generation: 1,
                key_epoch: 0,
            }),
            claim_expiry: Some(expiry),
        }
    }

    #[test]
    fn session_claim_batch_requires_an_array_and_refuses_the_singular_field() {
        let binding =
            engram_core::cloud::rows::SessionClaimWire::try_from(claim(9, 1, 1000)).unwrap();
        for body in [
            serde_json::json!({"operation":"session_claim_batch", "claim": &binding}),
            serde_json::json!({"operation":"session_claim_batch", "claim": &binding, "claims": [&binding]}),
        ] {
            assert!(serde_json::from_value::<SessionRouteRequest>(body).is_err());
        }
        let request = serde_json::from_value::<SessionRouteRequest>(
            serde_json::json!({"operation":"session_claim_batch", "claims": [&binding]}),
        )
        .unwrap();
        let SessionRouteRequest::SessionClaimBatch(batch) = request else {
            panic!("wrong claim request variant");
        };
        assert_eq!(batch.claims, vec![binding]);
    }

    #[test]
    fn attestation_replaces_a_full_root_set_with_a_disjoint_union() {
        let mut rows = MemRows::new();
        rows.apply(&[Effect::UpdateRegisters(rows_sql::Registers {
            account_generation: 1,
            ..Default::default()
        })])
        .unwrap();
        for n in 0..1024u32 {
            let mut id = [0x72; 16];
            id[12..].copy_from_slice(&n.to_be_bytes());
            let mut object = claim(0x72, n as u64 + 1, 1000);
            object.object_id = id;
            object.state = ObjectState::Live;
            rows.apply(&[
                Effect::InsertObject(object),
                Effect::InsertSessionRoot {
                    session_ref: [2; 16],
                    device: [9; 16],
                    object_id: id,
                },
            ])
            .unwrap();
        }
        for marker in [0x73, 0x74] {
            let object = claim(marker, 2000 + marker as u64, 1000);
            let head = rows_sql::SessionSettleHead {
                binding: rows_sql::SessionSettleBinding {
                    object_id: object.object_id,
                    object_type: object.object_type,
                    wire_len: object.wire_len,
                    wire_b3: object.wire_b3,
                },
                matched: true,
            };
            rows.apply(&[Effect::InsertObject(object)]).unwrap();
            let effects = attest_effects(&rows, &[2; 16], &[9; 16], &[[marker; 16]], &[head], 0)
                .expect("attestation must replace full roots even with a disjoint union");
            rows.apply(&effects).unwrap();
            assert_eq!(
                rows.session_roots(&[2; 16], &[9; 16])
                    .unwrap()
                    .unwrap()
                    .roots,
                vec![[marker; 16]]
            );
        }
    }

    #[test]
    fn interrupted_registration_refuses_attestation_then_identical_retry_settles_children() {
        use rows_sql::{IndexChild, IndexChildKind, SessionSettleHead};
        let mut rows = MemRows::default();
        let mut registers = rows.registers().unwrap();
        registers.account_generation = 1;
        rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
        apply_claim_batch(
            &mut rows,
            "test-account",
            vec![claim(10, 1, 1000), claim(11, 1, 1000), claim(12, 1, 1000)],
            1,
        )
        .unwrap();
        let children = vec![
            IndexChild {
                child_id: [11; 16],
                kind: IndexChildKind::Slab,
            },
            IndexChild {
                child_id: [12; 16],
                kind: IndexChildKind::HeaderArchive,
            },
        ];
        let mut hash = blake3::Hasher::new();
        for child in &children {
            hash.update(&child.child_id);
        }
        let declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: [10; 16],
            level: IndexLevel::Leaf,
            child_count: 2,
            set_digest: *hash.finalize().as_bytes(),
            finalized: false,
        };
        rows.apply(&rows_sql::declare_index(&rows, declaration.clone(), [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            rows_sql::register_index_chunk(&rows, [10; 16], &children[..1])
                .unwrap()
                .effects(),
        )
        .unwrap();
        let roots = [[10; 16]];
        assert!(
            matches!(require_recorded_indexes(&rows, &[[99; 16]]), Err(RowsError::Conflict(code)) if code == "index_membership_unrecorded")
        );
        assert!(
            matches!(require_recorded_indexes(&rows, &roots), Err(RowsError::Conflict(code)) if code == "index_membership_unrecorded")
        );
        assert!(
            matches!(rows_sql::session_settle_heads_needed(&rows, &[2; 16], &roots, 1), Err(RowsError::Conflict(code)) if code == "index_membership_unrecorded")
        );
        let root = rows.object(&[10; 16]).unwrap().unwrap();
        let partial_heads = [SessionSettleHead {
            binding: rows_sql::SessionSettleBinding {
                object_id: root.object_id,
                object_type: root.object_type,
                wire_len: root.wire_len,
                wire_b3: root.wire_b3,
            },
            matched: true,
        }];
        assert!(
            matches!(attest_effects(&rows, &[2; 16], &[9; 16], &roots, &partial_heads, 0), Err(RowsError::Conflict(code)) if code == "index_membership_unrecorded")
        );
        assert!(rows_sql::finalize_index(&rows, [10; 16]).is_err());
        rows.apply(&rows_sql::declare_index(&rows, declaration, [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            rows_sql::register_index_chunk(&rows, [10; 16], &children)
                .unwrap()
                .effects(),
        )
        .unwrap();
        rows.apply(rows_sql::finalize_index(&rows, [10; 16]).unwrap().effects())
            .unwrap();
        require_recorded_indexes(&rows, &roots).unwrap();
        let mut heads: Vec<_> = rows_sql::session_settle_heads_needed(&rows, &[2; 16], &roots, 1)
            .unwrap()
            .into_iter()
            .map(|binding| SessionSettleHead {
                binding,
                matched: true,
            })
            .collect();
        assert_eq!(heads.len(), 3);
        heads
            .iter_mut()
            .find(|h| h.binding.object_id == [11; 16])
            .unwrap()
            .matched = false;
        assert!(
            matches!(attest_effects(&rows, &[2; 16], &[9; 16], &roots, &heads, 0), Err(RowsError::Conflict(code)) if code == "upload_unverified")
        );
        assert_eq!(
            rows.object(&[11; 16]).unwrap().unwrap().state,
            ObjectState::Claimed
        );
        heads.iter_mut().for_each(|h| h.matched = true);
        rows.apply(&attest_effects(&rows, &[2; 16], &[9; 16], &roots, &heads, 0).unwrap())
            .unwrap();
        for id in [10, 11, 12] {
            assert_eq!(
                rows.object(&[id; 16]).unwrap().unwrap().state,
                ObjectState::Live
            );
        }
        assert_eq!(
            rows.session_roots(&[2; 16], &[9; 16])
                .unwrap()
                .unwrap()
                .roots,
            roots
        );
    }

    #[test]
    fn batch_claims_share_sequence_and_readopt_before_watermark() {
        let mut rows = MemRows::default();
        let mut registers = rows.registers().unwrap();
        registers.account_generation = 1;
        rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
        apply_claim_batch(
            &mut rows,
            "test-account",
            vec![claim(10, 1, 100), claim(11, 1, 100)],
            1,
        )
        .unwrap();
        assert_eq!(rows.registers().unwrap().used_bytes, 200);
        apply_claim_batch(&mut rows, "test-account", vec![claim(12, 2, 100)], 1).unwrap();
        apply_claim_batch(
            &mut rows,
            "test-account",
            vec![claim(10, 1, 200), claim(11, 1, 200)],
            2,
        )
        .unwrap();
        assert_eq!(
            rows.object(&[10; 16]).unwrap().unwrap().claim_expiry,
            Some(200)
        );
        assert_eq!(
            rows.object(&[11; 16]).unwrap().unwrap().claim_expiry,
            Some(200)
        );
        assert_eq!(rows.registers().unwrap().used_bytes, 300);
        assert_eq!(
            rows.session_watermark(&[2; 16]).unwrap().unwrap().watermark,
            2
        );
        assert!(matches!(
            apply_claim_batch(&mut rows, "test-account", vec![claim(13, 1, 200)], 2),
            Err(RowsError::SessionClaimSeqConflict { watermark: 2 })
        ));
        apply_claim_batch(
            &mut rows,
            "test-account",
            vec![claim(14, 5, 300), claim(15, 3, 300)],
            3,
        )
        .unwrap();
        assert_eq!(
            rows.session_watermark(&[2; 16]).unwrap().unwrap().watermark,
            5
        );
    }
}
