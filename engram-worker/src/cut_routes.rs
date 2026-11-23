use super::rows_sql::*;
use super::{hex, EngramAccountDo};
use crate::decode_hex as unhex;
use engram_core::agent_sync::{self, CutKind, CutRequest, Header};
use serde_json::{json, Value};
use worker::{Method, Request, Response, Result};

fn response(status: u16, body: Value) -> Result<Response> {
    Ok(Response::from_json(&body)?.with_status(status))
}
fn error(status: u16, code: &str) -> Result<Response> {
    response(status, json!({"error":code}))
}

pub(super) fn transaction_reply(result: R<(u16, Value)>) -> (u16, Value) {
    result.unwrap_or_else(|error| {
        crate::do_rows::log_line(&format!("cut transaction unavailable: {error}"));
        (503, json!({"error":"unavailable"}))
    })
}

fn authorized_signer<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: &[u8; 32],
    token_device: Option<[u8; 16]>,
) -> R<Option<[u8; 16]>> {
    Ok(rows
        .resolve_bound_device(key)?
        .filter(|d| Some(*d) == token_device))
}
fn receipt_value(kind: CutKind, digest: &[u8; 32]) -> Value {
    match kind {
        CutKind::Manifest => json!({"kind":"manifest","digest":hex(digest)}),
        CutKind::Abort => json!({"kind":"abort"}),
    }
}

pub(super) fn mutate(
    rows: &mut (impl AccountRows + ?Sized),
    cut_id: [u8; 16],
    request: &CutRequest,
    signer: Option<[u8; 16]>,
    account: Option<[u8; 16]>,
) -> R<(u16, Value)> {
    // Membership and authenticated route binding precede even receipt replay.
    if signer.is_none() {
        return Ok((403, json!({"error":"not_member"})));
    }
    let Header::Cut {
        common,
        cut_id: header_id,
        kind,
    } = &request.envelope.header;
    if *header_id != cut_id {
        return Ok((422, json!({"error":"verify_failed"})));
    }
    if crate::bounded_sql_integer(common.control_seq).is_err() {
        return Ok((400, json!({"error":"sql_integer_precision_overflow"})));
    }
    if Some(common.account_id) != account || request.envelope.verify_signature().is_err() {
        return Ok((422, json!({"error":"verify_failed"})));
    }
    if *kind == CutKind::Abort && request.digest != [0; 32] {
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
    if let Some(receipt) = rows.cut_receipt(&cut_id)? {
        let matching = receipt.kind == *kind && receipt.digest == request.digest;
        let mut value = receipt_value(receipt.kind, &receipt.digest);
        if matching {
            value["replayed"] = json!(true);
            return Ok((200, value));
        }
        value["error"] = json!("id_reused");
        return Ok((409, value));
    }
    // The receipt and envelope share one immutable row, so an abort that wins
    // the transaction also fences a manifest that arrives after it.
    rows.apply(&[Effect::InsertCutReceipt(CutReceiptRow {
        cut_id,
        kind: *kind,
        digest: request.digest,
        wire: request.envelope.encode(),
    })])?;
    let mut value = receipt_value(*kind, &request.digest);
    value["replayed"] = json!(false);
    Ok((200, value))
}

pub(super) fn read(
    rows: &(impl AccountRows + ?Sized),
    cut_id: &[u8; 16],
    token_device: Option<[u8; 16]>,
) -> R<(u16, Value)> {
    let Some(device) = token_device else {
        return Ok((403, json!({"error":"not_member"})));
    };
    if !rows.roster()?.devices.contains(&device) {
        return Ok((403, json!({"error":"not_member"})));
    }
    match rows.cut_receipt(cut_id)? {
        Some(r) if r.kind == CutKind::Manifest => Ok((
            200,
            json!({
                "envelope":hex(&r.wire), "digest":hex(&r.digest)
            }),
        )),
        _ => Ok((404, json!({"error":"not_found"}))),
    }
}

pub async fn dispatch<B: SqlBackend + 'static>(
    req: &mut Request,
    rows: &SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    if parts.get(2) != Some(&"cut") {
        return None;
    }
    Some(
        async {
            let (Some(account), Some(cut_id)) = (
                parts.get(1).and_then(|s| unhex::<16>(s)),
                parts.get(3).and_then(|s| unhex::<16>(s)),
            ) else {
                return error(422, "invalid_request");
            };
            if parts.len() != 4 {
                return error(404, "not_found");
            }
            let token_device = req
                .headers()
                .get(crate::DEVICE_PSEUDONYM_HEADER)?
                .and_then(|s| unhex::<16>(&s));
            if token_device.is_none() {
                return error(403, "not_member");
            }
            let result = match req.method() {
                Method::Put => {
                    rows.prepare_cut_schema()
                        .map_err(|e| worker::Error::RustError(e.to_string()))?;
                    let Some(body) = crate::read_limited_body(
                        req,
                        agent_sync::limits::CUT_MANIFEST_BODY_CAP as u64,
                    )
                    .await?
                    else {
                        return response(413, json!({"error":"too_large","field":"body"}));
                    };
                    let request = match CutRequest::decode(&body) {
                        Ok(r) => r,
                        Err(agent_sync::Error::TooLarge { field, .. }) => {
                            return response(413, json!({"error":"too_large","field":field}))
                        }
                        Err(_) => return error(422, "verify_failed"),
                    };
                    account_do
                        .in_row_transaction(rows, move |rows| {
                            let signer = authorized_signer(
                                rows,
                                &request.envelope.header.common().signer,
                                token_device,
                            )?;
                            mutate(rows, cut_id, &request, signer, Some(account))
                        })
                        .await
                }
                Method::Get => read(rows, &cut_id, token_device),
                _ => return error(404, "not_found"),
            };
            let (status, value) = transaction_reply(result);
            response(status, value)
        }
        .await
        .or_else(|detail| {
            worker::console_error!("cut route unavailable: {detail}");
            error(503, "unavailable")
        }),
    )
}
