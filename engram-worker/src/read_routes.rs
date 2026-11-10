use super::*;
use rows_sql::{AccountRows, EntryState, GenerationState, RowsError};

/// Reads are paged independently so a generation with many entries cannot
/// multiply the size of a generation-list response.
enum ReadRequest {
    Chain {
        from: u64,
        cursor: Option<String>,
    },
    Generations {
        after: Option<String>,
    },
    Entries {
        device: [u8; 16],
        rank: u64,
        after: Option<String>,
    },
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
        return Some(Response::from_json(&serde_json::json!({
            "devices": roster.devices.into_iter().map(|device| hex(&device)).collect::<Vec<_>>(),
            "head": hex(&head),
            "generation": generation,
        })));
    }
    if !path.ends_with("/chain") && !path.ends_with("/generations") {
        return None;
    }
    if let Some(response) = crate::v3::retention::generation_dispatch(req, rows) {
        return Some(response);
    }
    Some(serve(req, rows))
}

fn serve<B: rows_sql::SqlBackend + 'static>(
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
        if params
            .keys()
            .any(|key| !matches!(key.as_str(), "device" | "rank" | "after"))
        {
            return Response::error("invalid_generations_query", 400);
        }
        match (params.remove("device"), params.remove("rank")) {
            (None, None) => ReadRequest::Generations {
                after: params.remove("after"),
            },
            (Some(device), Some(rank)) => {
                let Some(device) = hex_to_array::<16>(&device) else {
                    return Response::error("invalid_device", 400);
                };
                let rank = match rank.parse::<u64>() {
                    Ok(rank) => rank,
                    _ => return Response::error("invalid_rank", 400),
                };
                if let Err(code) = crate::bounded_sql_integer(rank) {
                    return crate::typed_error(400, code);
                }
                ReadRequest::Entries {
                    device,
                    rank,
                    after: params.remove("after"),
                }
            }
            _ => return Response::error("device_and_rank_required", 400),
        }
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
        ReadRequest::Generations { after } => {
            let page = match rows.generations_page(after) {
                Ok(page) => page,
                Err(error) => return row_error(error),
            };
            let values: Vec<_> = page
                .rows
                .into_iter()
                .map(|row| {
                    serde_json::json!({
                        "device": hex(&row.device), "rank": row.rank,
                        "manifest_id": hex(&row.manifest_id),
                        "commit_hash": hex(&row.commit_hash),
                        "state": match row.state {
                            GenerationState::Staged => "staged",
                            GenerationState::Retained => "retained",
                            GenerationState::Deleting(_) => "deleting",
                        },
                        "captured_at": row.published_at,
                    })
                })
                .collect();
            Response::from_json(&serde_json::json!({"rows": values, "next": page.next}))
        }
        ReadRequest::Entries {
            device,
            rank,
            after,
        } => {
            match rows.generation(&device, rank) {
                Ok(Some(row)) if row.state != GenerationState::Staged => {}
                Ok(_) => return Response::error("generation_not_found", 404),
                Err(error) => return row_error(error),
            }
            let page = match rows.generation_entries(&device, rank, after) {
                Ok(page) => page,
                Err(error) => return row_error(error),
            };
            let values: Vec<_> = page
                .rows
                .into_iter()
                .map(|row| {
                    serde_json::json!({
                        "entry_pseudonym": hex(&row.entry_pseudonym),
                        "disposition": row.disposition,
                        "state": match row.entry_state {
                            EntryState::Retained => "retained",
                            EntryState::Quarantined(_) => "quarantined",
                            EntryState::Retiring(_) => "retiring",
                            EntryState::Rescuing(_) => "rescuing",
                            EntryState::Retired => "retired",
                            EntryState::Lost => "lost",
                        },
                    })
                })
                .collect();
            Response::from_json(&serde_json::json!({"rows": values, "next": page.next}))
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
