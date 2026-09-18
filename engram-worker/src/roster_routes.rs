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
            if record.is_empty() || blake3::hash(&record).as_bytes() != &new_head {
                return Err(RowsError::InvalidInput(
                    "control_record_hash_mismatch".into(),
                ));
            }
            if seq == 0 || !rows.chain_page(seq, None)?.rows.is_empty() {
                return Err(RowsError::Conflict("control_sequence_conflict".into()));
            }
            devices.sort_unstable();
            devices.dedup();
            if devices.is_empty() {
                return Err(RowsError::InvalidInput("roster_empty".into()));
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
        rows.apply(&[
            Effect::SetControlHead([1; 32]),
            Effect::UpdateRoster(RosterState {
                devices: vec![[2; 16]],
            }),
        ])
        .unwrap();
        let record = b"roster update".to_vec();
        let new_head = *blake3::hash(&record).as_bytes();
        let effects = roster_effects(
            &rows,
            RosterRequest::ControlHeadCas {
                expected_head: [1; 32],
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
                expected_head: [1; 32],
                new_head,
                seq: 2,
                record: b"other".to_vec(),
                devices: vec![[2; 16]],
            }
        )
        .is_err());
    }
}
