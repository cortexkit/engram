use super::*;
use crate::typed_error;
use engram_core::control::{record_from_bytes, ControlRecord};
use engram_core::device_name::{DeviceNameRecord, MAX_SEALED_LEN, MIN_SEALED_LEN};
use rows_sql::{AccountRows, Effect, RowsError};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

const RECORD_KIND_NOT_ALLOWED: &str = "record_kind_not_allowed";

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

impl RosterRequest {
    fn decode_record(&self) -> Option<ControlRecord> {
        let Self::ControlHeadCas { record, .. } = self;
        record_from_bytes(record)
    }
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() == Method::Put && req.path().ends_with("/device-name") {
        return Some(put_device_name(req, rows, account_do).await);
    }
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
    match rows.device_enrolled(&caller) {
        Ok(true) => {}
        Ok(false) => return Some(typed_error(403, "device_not_enrolled")),
        Err(error) => return Some(crate::internal_error("roster", &error)),
    }
    let request = match req.json::<RosterRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_roster_request")),
    };
    let candidate = request.decode_record();
    let minimum_reader = match candidate.as_ref().map(|record| &record.body) {
        Some(RecordBody::RecoveryRenew { .. }) => {
            Some(rows_sql::control_reader::RECOVERY_RENEW_CONTROL_READER)
        }
        Some(RecordBody::RecoveryLock { .. }) => {
            Some(rows_sql::control_reader::RECOVERY_LOCK_CONTROL_READER)
        }
        _ => None,
    };
    let copy = match candidate.as_ref().map(|record| &record.body) {
        Some(RecordBody::RecoveryRenew {
            new_wrapper_locator,
            new_wrapper_ct_hash,
            wrapper_epoch,
            ..
        }) => Some(
            check_renewal_copy(
                rows,
                account_do,
                &req.path(),
                new_wrapper_locator,
                new_wrapper_ct_hash,
                *wrapper_epoch,
            )
            .await,
        ),
        _ => None,
    };
    let rotation = match candidate.as_ref().map(|record| &record.body) {
        Some(RecordBody::KeyRotate {
            new_wrapper_locator,
            new_wrapper_ct_hash,
            ..
        }) => Some((*new_wrapper_locator, *new_wrapper_ct_hash)),
        _ => None,
    };
    let cache = std::rc::Rc::clone(&account_do.verified_fold);
    Some(
        match account_do
            .in_row_transaction(rows, move |page| {
                require_enrolled(&*page, &caller)?;
                let (effects, bindings) =
                    roster_effects_cached(&*page, request, candidate, Some(&cache))?;
                // A rotation deletes every other copy, so landing without its
                // own would leave the account with none. The row exists only
                // after storage accepted the bytes.
                if let Some((locator, hash)) = rotation {
                    stored_copy(&*page, &locator, &hash)?;
                }
                if let Some(minimum) = minimum_reader {
                    let devices = page.devices_below_control_reader(minimum)?;
                    if !devices.is_empty() {
                        return Ok(devices);
                    }
                }
                if let Some(copy) = copy {
                    copy?;
                }
                page.apply(&effects)?;
                page.replace_roster_bindings(&bindings)?;
                Ok(Vec::new())
            })
            .await
        {
            Ok(devices) if devices.is_empty() => {
                Response::from_json(&serde_json::json!({"applied": true}))
            }
            Ok(devices) => Response::from_json(&serde_json::json!({
                "code": "readers_not_ready",
                "detail": {"computers": devices.iter().map(|id| hex(id)).collect::<Vec<_>>()},
            }))
            .map(|response| response.with_status(409)),
            Err(RowsError::Conflict(code)) if code == RECORD_KIND_NOT_ALLOWED => {
                typed_error(403, &code)
            }
            Err(RowsError::Conflict(code)) => typed_error(409, &code),
            Err(RowsError::InvalidInput(code)) => typed_error(400, &code),
            Err(error) => crate::internal_error("roster", &error),
        },
    )
}

/// The stored copy that a record names, if its bytes are the signed ones. The
/// daemon answers `wrapper_missing` by uploading its copy again.
fn stored_copy(
    rows: &impl AccountRows,
    locator: &[u8; 32],
    hash: &[u8; 32],
) -> rows_sql::R<rows_sql::WrapperRow> {
    let row = rows
        .wrapper(locator)?
        .ok_or_else(|| RowsError::Conflict("wrapper_missing".into()))?;
    if row.wire_b3 != *hash {
        return Err(RowsError::Conflict("wrapper_hash_mismatch".into()));
    }
    Ok(row)
}

async fn check_renewal_copy<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    path: &str,
    locator: &[u8; 32],
    hash: &[u8; 32],
    epoch: u32,
) -> rows_sql::R<()> {
    let missing = || RowsError::Conflict("wrapper_missing".into());
    let mismatch = || RowsError::Conflict("wrapper_hash_mismatch".into());
    let storage_error = |error: worker::Error| RowsError::Storage(error.to_string());
    // The account dispatcher holds the wrapper-writer lock until the append
    // commits. A bound row alone cannot prove the replacement bytes exist.
    let row = stored_copy(rows, locator, hash)?;
    let account = path.split('/').nth(2).unwrap_or_default();
    let key = crate::wrapper_routes::key(account, &hex(locator));
    let bucket = account_do
        .env
        .bucket("ENGRAM_OBJECTS")
        .map_err(storage_error)?;
    rows.counting()
        .counters()
        .add_usage(crate::metering::MeterDelta {
            r2_class_b_ops: 1,
            ..Default::default()
        });
    let object = bucket
        .get(key)
        .execute()
        .await
        .map_err(storage_error)?
        .ok_or_else(missing)?;
    if object.size() != row.wire_len {
        return Err(mismatch());
    }
    let body = object.body().ok_or_else(missing)?;
    let wire = body.bytes().await.map_err(storage_error)?;
    if blake3::hash(&wire).as_bytes() != hash {
        return Err(mismatch());
    }
    if crate::wrapper_routes::format_2_epoch(&wire) != Some(epoch) {
        return Err(RowsError::Conflict("wrapper_frame_mismatch".into()));
    }
    Ok(())
}

async fn put_device_name<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let Some(caller) = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|value| hex_to_array::<16>(&value))
    else {
        return typed_error(403, "device_token_required");
    };
    let Ok(record) = req.json::<DeviceNameRecord>().await else {
        return typed_error(400, "malformed_device_name");
    };
    if record.device != caller {
        return typed_error(403, "device_name_owner_mismatch");
    }
    if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&record.sealed.len()) {
        return typed_error(400, "invalid_sealed_device_name_size");
    }
    let now = crate::request_now(req, &account_do.env)?;
    match account_do
        .in_ownership_transaction(rows, move |page| {
            // The roster can change while the body is read or the transaction is opened.
            require_enrolled(&*page, &caller)?;
            page.put_device_name(&record, now)
        })
        .await
    {
        Ok(()) => Ok(Response::empty()?.with_status(204)),
        Err(RowsError::Conflict(code)) if code == "device_not_enrolled" => typed_error(403, &code),
        Err(RowsError::Conflict(code)) => typed_error(409, &code),
        Err(error) => crate::internal_error("device-name", &error),
    }
}

/// The effects of a roster CAS, and the key bindings of the chain it produces.
#[cfg(test)]
fn roster_effects(
    rows: &impl AccountRows,
    request: RosterRequest,
) -> std::result::Result<(Vec<Effect>, Vec<rows_sql::RosterKeyBinding>), RowsError> {
    let candidate = request.decode_record();
    roster_effects_cached(rows, request, candidate, None)
}
fn roster_effects_cached(
    rows: &impl AccountRows,
    request: RosterRequest,
    candidate: Option<ControlRecord>,
    cache: Option<&VerifiedFoldCache>,
) -> std::result::Result<(Vec<Effect>, Vec<rows_sql::RosterKeyBinding>), RowsError> {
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
            let candidate = candidate
                .ok_or_else(|| RowsError::InvalidInput("control_record_malformed".into()))?;
            crate::bounded_sql_integer(candidate.seq)
                .map_err(|code| RowsError::InvalidInput(code.into()))?;
            match candidate.body {
                RecordBody::RosterAdd { .. }
                | RecordBody::RosterRevoke { .. }
                | RecordBody::KeyRotate { .. }
                | RecordBody::RosterRekey { .. }
                | RecordBody::RecoveryRenew { .. }
                | RecordBody::RecoveryLock { .. } => {}
                // Genesis cannot extend an enrolled roster. Keep the existing
                // sequence and fold checks for its refusal.
                RecordBody::Genesis { .. } => {}
                // A valid recovery signature does not replace the account JWT
                // required by /recovery.
                RecordBody::RecoveryReset { .. } | RecordBody::GcPlan { .. } => {
                    return Err(RowsError::Conflict(RECORD_KIND_NOT_ALLOWED.into()));
                }
                // The lifecycle route applies the signed effect atomically
                // with its append; a roster append cannot carry out that effect.
                RecordBody::Lifecycle(_) => {
                    return Err(RowsError::Conflict(
                        "lifecycle_record_requires_lifecycle_route".into(),
                    ));
                }
            }
            if candidate.parent != expected_head
                || candidate.seq != seq
                || engram_core::control::record_hash(&candidate) != new_head
                || engram_core::control::record_to_bytes(&candidate) != record
            {
                return Err(RowsError::InvalidInput(
                    "control_record_hash_mismatch".into(),
                ));
            }
            let mut fold = verified_fold(rows, cache)?;
            if seq == 0 || seq != fold.state().head_seq + 1 {
                return Err(RowsError::Conflict("control_sequence_conflict".into()));
            }
            if !fold.has_room_for(&candidate) {
                return Err(RowsError::Conflict(CONTROL_CHAIN_FULL.into()));
            }
            fold.push_new(&candidate)
                .map_err(|_| RowsError::InvalidInput("control_record_invalid".into()))?;
            let projection = fold.state().clone();
            if let Some(cache) = cache {
                cache.remember(rows.registers()?.account_generation, fold);
            }
            devices.sort_unstable();
            devices.dedup();
            let mut projected: Vec<[u8; 16]> = projection.devices.values().copied().collect();
            projected.sort_unstable();
            if devices.is_empty() || devices != projected {
                return Err(RowsError::InvalidInput("roster_projection_mismatch".into()));
            }
            Ok((
                vec![
                    Effect::SetControlHead(new_head),
                    Effect::InsertChain(rows_sql::ChainRow { seq, wire: record }),
                    Effect::UpdateRoster(rows_sql::RosterState { devices }),
                ],
                rows_sql::chain_bindings(&projection),
            ))
        }
    }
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
        let (effects, bindings) = roster_effects(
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
        // The new key is bound to the pseudonym its ROSTER_ADD named, and the
        // genesis key keeps its own.
        let mut bound: Vec<_> = bindings
            .iter()
            .map(|binding| (binding.pubkey, binding.device))
            .collect();
        bound.sort_unstable();
        let mut expected = vec![
            (first.verifying_key().to_bytes(), [2; 16]),
            (second.verifying_key().to_bytes(), [3; 16]),
        ];
        expected.sort_unstable();
        assert_eq!(bound, expected);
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

    /// A well-formed, correctly signed lifecycle record on the right parent
    /// and seq is still refused by the roster CAS: its effect is applied only
    /// by the lifecycle route.
    #[test]
    fn control_head_cas_refuses_lifecycle_records() {
        let mut rows = MemRows::new();
        let first = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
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
            engram_core::control::RecordBody::Lifecycle(
                engram_core::control::LifecycleAct::PurgeRequest,
            ),
        );
        let refused = roster_effects(
            &rows,
            RosterRequest::ControlHeadCas {
                expected_head,
                new_head: engram_core::control::record_hash(&record),
                seq: 1,
                record: engram_core::control::record_to_bytes(&record),
                devices: vec![[2; 16]],
            },
        );
        assert!(
            matches!(&refused, Err(super::RowsError::Conflict(code)) if code == "lifecycle_record_requires_lifecycle_route"),
            "{refused:?}"
        );
        assert_eq!(rows.control_head().unwrap(), expected_head);
    }
}
