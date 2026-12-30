use super::*;
use rows_sql::{AccountRows, RowsError};

/// Control-chain reads are paged so account history cannot grow one response
/// without bound.
enum ReadRequest {
    Chain { from: u64, cursor: Option<String> },
}

pub fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &Request,
    rows: &rows_sql::SqlRows<B>,
) -> Option<Result<Response>> {
    if req.method() != Method::Get {
        return None;
    }
    let path = req.path();
    if path.ends_with("/roster") {
        let roster = match rows.roster() {
            Ok(roster) => roster,
            Err(error) => return Some(row_error(error)),
        };
        let head = match rows.control_head() {
            Ok(head) => head,
            Err(error) => return Some(row_error(error)),
        };
        let generation = match rows.registers() {
            Ok(registers) => registers.account_generation,
            Err(error) => return Some(row_error(error)),
        };
        let contact = match asked_contact(req, &roster.devices) {
            Ok(Some(device)) => match crate::v3::leases::renewed_at(rows, device) {
                Ok(renewed_at) => Some(serde_json::json!({
                    "device": hex(&device),
                    "now_ms": rows.request_time(),
                    "renewed_at_ms": renewed_at,
                })),
                Err(error) => return Some(row_error(error)),
            },
            Ok(None) => None,
            Err(()) => return Some(crate::typed_error(400, "invalid_roster_query")),
        };
        let mut reply = serde_json::json!({
            "devices": roster.devices.into_iter().map(|device| hex(&device)).collect::<Vec<_>>(),
            "head": hex(&head),
            "generation": generation,
        });
        match rows.device_names() {
            Ok(names) if !names.is_empty() => reply["names"] = serde_json::json!(names),
            Ok(_) => {}
            Err(error) => return Some(row_error(error)),
        }
        if let Some(contact) = contact {
            reply["contact"] = contact;
        }
        return Some(Response::from_json(&reply));
    }
    if !path.ends_with("/chain") && !path.ends_with("/generations") {
        return None;
    }
    if let Some(response) = crate::v3::retention::generation_dispatch(req, rows) {
        return Some(response);
    }
    Some(serve(req, rows))
}

/// The computer whose last contact a read of the list asks for, with
/// `?contact=<device id>`. It has to be on the list.
fn asked_contact(req: &Request, listed: &[[u8; 16]]) -> std::result::Result<Option<[u8; 16]>, ()> {
    let url = req.url().map_err(drop)?;
    let mut asked = url.query_pairs().filter(|(key, _)| key == "contact");
    let Some((_, id)) = asked.next() else {
        return Ok(None);
    };
    if asked.next().is_some() {
        return Err(());
    }
    // Compared as text, so that only the usual spelling of an id counts.
    let device = listed.iter().find(|device| hex(*device) == *id);
    device.map(|device| Some(*device)).ok_or(())
}

pub(super) fn serve<B: rows_sql::SqlBackend + 'static>(
    req: &Request,
    rows: &rows_sql::SqlRows<B>,
) -> Result<Response> {
    let url = req.url()?;
    let mut params = std::collections::BTreeMap::new();
    for (key, value) in url.query_pairs() {
        if params
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return Response::error("duplicate_query_parameter", 400);
        }
    }
    let request = if req.path().ends_with("/chain") {
        if params
            .keys()
            .any(|key| !matches!(key.as_str(), "from" | "cursor"))
        {
            return Response::error("invalid_chain_query", 400);
        }
        let from = match params
            .get("from")
            .map(|value| value.parse::<u64>())
            .transpose()
        {
            Ok(from) => from.unwrap_or(0),
            Err(_) => return Response::error("invalid_chain_from", 400),
        };
        if let Err(code) = crate::bounded_sql_integer(from) {
            return crate::typed_error(400, code);
        }
        ReadRequest::Chain {
            from,
            cursor: params.remove("cursor"),
        }
    } else {
        return Response::error("not found", 404);
    };
    match request {
        ReadRequest::Chain { from, cursor } => {
            let page = match rows.chain_page(from, cursor) {
                Ok(page) => page,
                Err(error) => return row_error(error),
            };
            let mut bytes = Vec::new();
            for row in page.rows {
                bytes.extend_from_slice(&(row.wire.len() as u32).to_le_bytes());
                bytes.extend_from_slice(&row.wire);
            }
            let mut response = Response::from_bytes(bytes)?;
            response
                .headers_mut()
                .set("Content-Type", "application/octet-stream")?;
            if let Some(cursor) = page.next {
                response
                    .headers_mut()
                    .set("x-engram-next-cursor", &cursor)?;
            }
            Ok(response)
        }
    }
}

fn row_error(error: RowsError) -> Result<Response> {
    match &error {
        RowsError::InvalidInput(_) | RowsError::CapacityExceeded { .. } => {
            Response::error(error.to_string(), 400)
        }
        _ => crate::internal_error("read", &error),
    }
}
