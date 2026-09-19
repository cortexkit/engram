use super::*;
use rows_sql::{AccountRows, Effect, RowsError};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum RosterRequest {
    ControlHeadCas {
        expected_head: [u8; 32],
        new_head: [u8; 32],
        seq: u64,
        record: Vec<u8>,
        devices: Vec<[u8; 16]>,
    },
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/roster") {
        return None;
    }
    let caller = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    let Some(caller) = caller else {
        return Some(typed_error(403, "device_token_required"));
    };
    let roster = match rows.roster() {
        Ok(roster) => roster,
        Err(error) => return Some(Response::error(error.to_string(), 500)),
    };
    if !roster.devices.contains(&caller) {
        return Some(typed_error(403, "device_not_enrolled"));
    }
    let request = match req.json::<RosterRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_roster_request")),
    };
    let effects = match roster_effects(rows, request) {
        Ok(effects) => effects,
        Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => {
            return Some(typed_error(409, &code));
        }
        Err(error) => return Some(Response::error(error.to_string(), 500)),
    };
    Some(match apply_effects(rows, account_do, effects).await {
        Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
        Err(error) => Response::error(error.to_string(), 500),
    })
}

fn roster_effects(
    rows: &impl AccountRows,
    request: RosterRequest,
) -> std::result::Result<Vec<Effect>, RowsError> {
    match request {
        RosterRequest::ControlHeadCas {
            expected_head,
            new_head,
            seq,
            record,
            mut devices,
        } => {
            if rows.control_head()? != expected_head {
                return Err(RowsError::Conflict("control_head_mismatch".into()));
            }
            let candidate = engram_core::control::record_from_bytes(&record)
                .ok_or_else(|| RowsError::InvalidInput("control_record_malformed".into()))?;
            if candidate.parent != expected_head
                || candidate.seq != seq
                || engram_core::control::record_hash(&candidate) != new_head
                || engram_core::control::record_to_bytes(&candidate) != record
            {
                return Err(RowsError::InvalidInput(
                    "control_record_hash_mismatch".into(),
                ));
            }
            let mut chain = Vec::new();
            let mut cursor = None;
            loop {
                let page = rows.chain_page(0, cursor.clone())?;
                for row in page.rows {
                    chain.push(
                        engram_core::control::record_from_bytes(&row.wire).ok_or_else(|| {
                            RowsError::InvalidInput("stored_control_record_malformed".into())
                        })?,
                    );
                    if chain.len() > 4_096 {
                        return Err(RowsError::InvalidInput("control_chain_too_long".into()));
                    }
                }
                match page.next {
                    Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                        return Err(RowsError::InvalidInput(
                            "control_chain_cursor_stalled".into(),
                        ));
                    }
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            if seq == 0 || seq != chain.len() as u64 {
                return Err(RowsError::Conflict("control_sequence_conflict".into()));
            }
            chain.push(candidate);
            let projection = engram_core::control::verify_chain(&chain)
                .map_err(|_| RowsError::InvalidInput("control_record_invalid".into()))?;
            devices.sort_unstable();
            devices.dedup();
            let mut projected: Vec<[u8; 16]> = projection.devices.values().copied().collect();
            projected.sort_unstable();
            if devices.is_empty() || devices != projected {
                return Err(RowsError::InvalidInput("roster_projection_mismatch".into()));
            }
            Ok(vec![
                Effect::SetControlHead(new_head),
                Effect::InsertChain(rows_sql::ChainRow { seq, wire: record }),
                Effect::UpdateRoster(rows_sql::RosterState { devices }),
            ])
        }
    }
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{AccountRows, Effect, MemRows, RosterState};
    use super::{roster_effects, RosterRequest};

    #[test]
    fn control_head_cas_is_exact_and_chain_visible() {
        let mut rows = MemRows::new();
        let first = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let second = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
        let genesis = engram_core::control::sign_record(
            [0; 32],
            0,
            &first,
            engram_core::control::RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [2; 16],
                recovery_authority_pubkey: [0x33; 32],
                bmk_commitment: [0x44; 32],
                wrapper_locator: [0x55; 32],
                ts: 1,
            },
        );
        let expected_head = engram_core::control::record_hash(&genesis);
        rows.apply(&[
            Effect::SetControlHead(expected_head),
            Effect::InsertChain(super::rows_sql::ChainRow {
                seq: 0,
                wire: engram_core::control::record_to_bytes(&genesis),
            }),
            Effect::UpdateRoster(RosterState {
                devices: vec![[2; 16]],
            }),
        ])
        .unwrap();
        let record = engram_core::control::sign_record(
            expected_head,
            1,
            &first,
            engram_core::control::RecordBody::RosterAdd {
                new_pubkey: second.verifying_key().to_bytes(),
                device_pseudonym: [3; 16],
                ts: 2,
            },
        );
        let new_head = engram_core::control::record_hash(&record);
        let record = engram_core::control::record_to_bytes(&record);
        let effects = roster_effects(
            &rows,
            RosterRequest::ControlHeadCas {
                expected_head,
                new_head,
                seq: 1,
                record,
                devices: vec![[3; 16], [2; 16], [3; 16]],
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.control_head().unwrap(), new_head);
        assert_eq!(rows.roster().unwrap().devices, vec![[2; 16], [3; 16]]);
        assert_eq!(rows.chain_page(1, None).unwrap().rows[0].seq, 1);
        assert!(roster_effects(
            &rows,
            RosterRequest::ControlHeadCas {
                expected_head,
                new_head,
                seq: 2,
                record: b"other".to_vec(),
                devices: vec![[2; 16]],
            }
        )
        .is_err());
    }
}
