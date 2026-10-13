//! Encrypted identity log, checkout claims and versioned records. Receipts are
//! checked before compare-and-swap so retries report their original outcome.
use super::*;
use engram_core::agent_sync::{self, ClaimKind, Header, MutationRequest, RecordMutationRequest};
use rows_sql::*;
use serde_json::{json, Value};

use crate::decode_hex as unhex;
fn response(status: u16, body: Value) -> Result<Response> {
    Ok(Response::from_json(&body)?.with_status(status))
}
fn error(status: u16, code: &str) -> Result<Response> {
    response(status, json!({"error":code}))
}

// The transaction looks up the signer's key in the account's current device roster.
pub(super) fn mutate(
    rows: &mut impl AccountRows,
    request: &MutationRequest,
    signer: Option<[u8; 16]>,
) -> R<(u16, Value)> {
    let Some(signer) = signer else {
        return Ok((403, json!({"error":"not_member"})));
    };
    // This handler writes identity-log and claim rows only. A cut manifest
    // or abort envelope is refused here; cut envelopes are stored by a
    // separate cut manifest route.
    if matches!(request.envelope.header, Header::Cut { .. }) {
        return Ok((422, json!({"error":"verify_failed"})));
    }
    let claim = matches!(request.envelope.header, Header::Claim { .. });
    if let Some(receipt) = rows.agent_receipt(claim, &request.request_id)? {
        return Ok(if receipt.digest == request.digest {
            (
                200,
                if claim {
                    json!({"epoch":receipt.outcome,"replayed":true})
                } else {
                    json!({"position":receipt.outcome,"replayed":true})
                },
            )
        } else {
            (409, json!({"error":"id_reused"}))
        });
    }
    let wire = request.envelope.encode();
    let (outcome, mut effects) = match &request.envelope.header {
        Header::Log {
            position, entry_id, ..
        } => {
            if *entry_id != request.request_id || *position == 0 {
                return Ok((422, json!({"error":"verify_failed"})));
            }
            let head = rows.identity_head()?;
            if head.checked_add(1) != Some(*position) {
                return Ok((409, json!({"error":"head_moved","head":head})));
            }
            (
                *position,
                vec![
                    Effect::InsertIdentityEntry(IdentityEntryRow {
                        position: *position,
                        wire,
                    }),
                    Effect::SetIdentityHead(*position),
                ],
            )
        }
        Header::Claim {
            row_key,
            epoch,
            holder,
            kind,
            ..
        } => {
            let current = rows.agent_claim(row_key)?;
            let old_epoch = current.as_ref().map_or(0, |r| r.epoch);
            let old_holder = current.as_ref().map_or([0; 16], |r| r.holder);
            if old_epoch.checked_add(1) != Some(*epoch) {
                return Ok((
                    409,
                    json!({"error":"epoch_moved","epoch":old_epoch,"holder":hex(&old_holder)}),
                ));
            }
            if *kind == ClaimKind::Move && (current.is_none() || old_holder != signer) {
                return Ok((
                    409,
                    json!({"error":"not_holder","epoch":old_epoch,"holder":hex(&old_holder)}),
                ));
            }
            if !rows.roster()?.devices.contains(holder) {
                return Ok((422, json!({"error":"invalid_target"})));
            }
            (
                *epoch,
                vec![Effect::UpsertAgentClaim(AgentClaimRow {
                    row_key: *row_key,
                    epoch: *epoch,
                    holder: *holder,
                    wire,
                })],
            )
        }
        Header::Cut { .. } => return Ok((422, json!({"error":"verify_failed"}))),
    };
    effects.push(Effect::InsertAgentReceipt(AgentReceiptRow {
        claim,
        id: request.request_id,
        digest: request.digest,
        outcome,
    }));
    rows.apply(&effects)?;
    Ok((
        200,
        if claim {
            json!({"epoch":outcome,"replayed":false})
        } else {
            json!({"position":outcome,"replayed":false})
        },
    ))
}

// Only current members may learn that their signed control head is stale.
// Reject unauthorized signers before verification or receipt replay.
pub(super) fn verified_mutate(
    rows: &mut impl AccountRows,
    request: &MutationRequest,
    signer: Option<[u8; 16]>,
    account: Option<[u8; 16]>,
) -> R<(u16, Value)> {
    if signer.is_none() {
        return mutate(rows, request, None);
    }
    let common = request.envelope.header.common();
    let integer = match &request.envelope.header {
        Header::Log { position, .. } => *position,
        Header::Claim { epoch, .. } => *epoch,
        Header::Cut { .. } => return Ok((422, json!({"error":"verify_failed"}))),
    };
    if crate::bounded_sql_integer(integer).is_err()
        || crate::bounded_sql_integer(common.control_seq).is_err()
    {
        return Ok((400, json!({"error":"sql_integer_precision_overflow"})));
    }
    if Some(common.account_id) != account || request.envelope.verify_signature().is_err() {
        return Ok((422, json!({"error":"verify_failed"})));
    }
    let tip = rows.chain_page(common.control_seq, None)?;
    if common.control_head != rows.control_head()?
        || tip.rows.len() != 1
        || tip.next.is_some()
        || tip.rows[0].seq != common.control_seq
    {
        return Ok((409, json!({"error":"control_head_stale"})));
    }
    mutate(rows, request, signer)
}

pub(super) fn log_page(rows: &impl AccountRows, after: u64, limit: usize) -> R<Vec<Value>> {
    let mut entries = Vec::new();
    let mut bytes = 0;
    // Fetch once; the byte budget is applied in memory, always admitting the first entry.
    for r in rows.identity_entries(after, limit)? {
        if !entries.is_empty() && bytes + r.wire.len() > 1024 * 1024 {
            break;
        }
        bytes += r.wire.len();
        entries.push(json!({"position":r.position,"envelope":hex(&r.wire)}));
    }
    Ok(entries)
}

pub(super) fn mutate_record(
    rows: &mut impl AccountRows,
    request: &RecordMutationRequest,
    signer: Option<[u8; 16]>,
) -> R<(u16, Value)> {
    let Some(author) = signer else {
        return Ok((403, json!({"error":"not_member"})));
    };
    // A lost reply may be retried after later versions land. Replay the receipt
    // before examining the current version, using the account-wide write ID.
    if let Some(receipt) = rows.agent_record_receipt(&request.request_id)? {
        return Ok(if request.digest == receipt.digest {
            (200, json!({"version":receipt.version,"replayed":true}))
        } else {
            (409, json!({"error":"id_reused"}))
        });
    }
    let header = &request.envelope.header;
    let current = rows.agent_record(&header.row_key)?;
    let current_version = current.as_ref().map_or(0, |r| r.version);
    if current_version.checked_add(1) != Some(header.version) {
        return Ok((
            409,
            json!({"error":"version_moved","current_version":current_version,
            "author":hex(&current.as_ref().map_or([0;16], |r| r.author))}),
        ));
    }
    let mut effects = vec![
        Effect::UpsertAgentRecord(AgentRecordRow {
            row_key: header.row_key,
            version: header.version,
            author,
            wire: request.envelope.encode(),
        }),
        Effect::InsertAgentRecordReceipt(AgentRecordReceiptRow {
            id: request.request_id,
            row_key: header.row_key,
            version: header.version,
            digest: request.digest,
        }),
    ];
    if let Some(through_version) = header.version.checked_sub(64) {
        effects.push(Effect::PruneAgentRecordReceipts {
            row_key: header.row_key,
            through_version,
        });
    }
    rows.apply(&effects)?;
    Ok((200, json!({"version":header.version,"replayed":false})))
}

pub(super) fn verified_mutate_record(
    rows: &mut impl AccountRows,
    request: &RecordMutationRequest,
    signer: Option<[u8; 16]>,
    account: Option<[u8; 16]>,
) -> R<(u16, Value)> {
    if signer.is_none() {
        return mutate_record(rows, request, None);
    }
    let common = &request.envelope.header.common;
    if crate::bounded_sql_integer(request.envelope.header.version).is_err()
        || crate::bounded_sql_integer(common.control_seq).is_err()
        || Some(common.account_id) != account
        || request.envelope.verify_signature().is_err()
    {
        return Ok((422, json!({"error":"verify_failed"})));
    }
    let tip = rows.chain_page(common.control_seq, None)?;
    if common.control_head != rows.control_head()?
        || tip.rows.len() != 1
        || tip.next.is_some()
        || tip.rows[0].seq != common.control_seq
    {
        return Ok((409, json!({"error":"control_head_stale"})));
    }
    mutate_record(rows, request, signer)
}

pub(super) fn record_read(rows: &impl AccountRows, key: &[u8; 32]) -> R<Value> {
    Ok(match rows.agent_record(key)? {
        None => json!({"version":0}),
        Some(r) => json!({"version":r.version,"envelope":hex(&r.wire)}),
    })
}

pub(super) fn record_keys(body: &[u8]) -> Option<Vec<[u8; 32]>> {
    #[derive(serde::Deserialize)]
    struct ReadMany {
        row_keys: Vec<String>,
    }
    let request: ReadMany = serde_json::from_slice(body).ok()?;
    if !(1..=64).contains(&request.row_keys.len()) {
        return None;
    }
    request.row_keys.iter().map(|s| unhex::<32>(s)).collect()
}

pub(super) fn record_page(rows: &impl AccountRows, keys: &[[u8; 32]]) -> R<Value> {
    let mut page = Vec::new();
    let mut bytes = 0;
    for key in keys {
        // Look up each key before checking the page-size limit, so duplicates
        // and the first row that does not fit in the remaining page are queried.
        let row = rows.agent_record(key)?;
        let size = row.as_ref().map_or(0, |r| r.wire.len());
        if !page.is_empty() && bytes + size > agent_sync::limits::PAGE_DATA_CAP {
            break;
        }
        bytes += size;
        page.push(match row {
            None => json!({"version":0}),
            Some(r) => json!({"version":r.version,"envelope":hex(&r.wire)}),
        });
    }
    let next = (page.len() < keys.len()).then_some(page.len());
    Ok(json!({"rows":page,"next":next}))
}

pub(super) fn transaction_reply(result: R<(u16, Value)>) -> (u16, Value) {
    result.unwrap_or_else(|error| {
        #[cfg(target_arch = "wasm32")]
        worker::console_error!("agent sync transaction unavailable: {error}");
        #[cfg(not(target_arch = "wasm32"))]
        eprintln!("agent sync transaction unavailable: {error}");
        (503, json!({"error":"unavailable"}))
    })
}

pub(super) fn authorized_signer<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: &[u8; 32],
    token_device: Option<[u8; 16]>,
) -> R<Option<[u8; 16]>> {
    Ok(rows
        .resolve_bound_device(key)?
        .filter(|d| Some(*d) == token_device))
}

pub async fn dispatch<B: SqlBackend + 'static>(
    req: &mut Request,
    rows: &SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let family = *parts.get(2)?;
    if !matches!(family, "identity-log" | "claim" | "record") {
        return None;
    }
    Some(
        async {
            if let Err(detail) = rows.prepare_agent_sync_schema() {
                worker::console_error!("agent sync schema unavailable: {detail}");
                return error(503, "unavailable");
            }
            let token_device = req
                .headers()
                .get(crate::DEVICE_PSEUDONYM_HEADER)?
                .and_then(|s| unhex::<16>(&s));
            if token_device.is_none() {
                return error(403, "not_member");
            }
            if family == "record" && req.method() == Method::Post {
                let cap = agent_sync::limits::RECORD_BODY_CAP;
                let Some(body) = crate::read_limited_body(req, cap as u64).await? else {
                    return response(413, json!({"error":"too_large","field":"body"}));
                };
                if parts.get(3) == Some(&"read_many") {
                    // Read raw bytes rather than Request::json: content type does
                    // not change the JSON contract of this endpoint.
                    let Some(keys) = record_keys(&body) else {
                        return error(422, "invalid_request");
                    };
                    let (status, value) =
                        transaction_reply(record_page(rows, &keys).map(|v| (200, v)));
                    return response(status, value);
                }
                if parts.get(3) != Some(&"cas") {
                    return error(404, "not_found");
                }
                let request = match RecordMutationRequest::decode(&body) {
                    Ok(r) => r,
                    Err(agent_sync::Error::TooLarge { field, .. }) => {
                        return response(413, json!({"error":"too_large","field":field}));
                    }
                    Err(_) => return error(422, "verify_failed"),
                };
                let account = parts.get(1).and_then(|s| unhex::<16>(s));
                let result = account_do
                    .in_row_transaction(rows, move |rows| {
                        let common = &request.envelope.header.common;
                        let signer = authorized_signer(rows, &common.signer, token_device)?;
                        verified_mutate_record(rows, &request, signer, account)
                    })
                    .await;
                let (status, value) = transaction_reply(result);
                return response(status, value);
            }
            if req.method() == Method::Post
                && ((family == "identity-log" && parts.get(3) == Some(&"append"))
                    || (family == "claim" && parts.get(3) == Some(&"change")))
            {
                let cap = agent_sync::limits::WORKER_BODY_CAP;
                let Some(body) = crate::read_limited_body(req, cap as u64).await? else {
                    return response(413, json!({"error":"too_large","field":"body"}));
                };
                let request = match MutationRequest::decode(&body, family == "claim") {
                    Ok(r) => r,
                    Err(agent_sync::Error::TooLarge { field, .. }) => {
                        return response(413, json!({"error":"too_large","field":field}))
                    }
                    Err(_) => return error(422, "verify_failed"),
                };
                let account = parts.get(1).and_then(|s| unhex::<16>(s));
                let result = account_do
                    .in_row_transaction(rows, move |rows| {
                        let common = request.envelope.header.common();
                        let signer = authorized_signer(rows, &common.signer, token_device)?;
                        verified_mutate(rows, &request, signer, account)
                    })
                    .await;
                let (status, value) = transaction_reply(result);
                return response(status, value);
            }
            let read = (|| -> R<(u16, Value)> {
                if req.method() != Method::Get {
                    return Ok((404, json!({"error":"not_found"})));
                }
                if family == "record" {
                    let Some(key) = parts.get(3).and_then(|s| unhex::<32>(s)) else {
                        return Ok((422, json!({"error":"invalid_request"})));
                    };
                    return Ok((200, record_read(rows, &key)?));
                }
                if family == "claim" {
                    let Some(key) = parts.get(3).and_then(|s| unhex::<32>(s)) else {
                        return Ok((422, json!({"error":"invalid_request"})));
                    };
                    return Ok((
                        200,
                        match rows.agent_claim(&key)? {
                            None => json!({"epoch":0}),
                            Some(r) => json!({"epoch":r.epoch,"envelope":hex(&r.wire)}),
                        },
                    ));
                }
                let url = req.url().map_err(|e| RowsError::Storage(e.to_string()))?;
                let mut after = 0;
                let mut limit = 128;
                for (k, v) in url.query_pairs() {
                    match k.as_ref() {
                        "after" => after = v.parse().unwrap_or(u64::MAX),
                        "limit" => limit = v.parse().unwrap_or(0),
                        _ => {}
                    }
                }
                if !(1..=128).contains(&limit) || crate::bounded_sql_integer(after).is_err() {
                    return Ok((422, json!({"error":"invalid_request"})));
                }
                let entries = log_page(rows, after, limit)?;
                Ok((200, json!({"head":rows.identity_head()?,"entries":entries})))
            })();
            match read {
                Ok((status, value)) => response(status, value),
                Err(e) => {
                    worker::console_error!("agent sync read unavailable: {}", e);
                    error(503, "unavailable")
                }
            }
        }
        .await
        .or_else(|detail| {
            worker::console_error!("agent sync unavailable: {detail}");
            error(503, "unavailable")
        }),
    )
}
