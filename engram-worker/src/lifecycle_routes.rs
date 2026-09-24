use super::*;
use rows_sql::{AccountRows, Effect, ObjectState, RowsError};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum LifecycleRequest {
    GenesisCreate {
        account_generation: u64,
        quota_bytes: u64,
        control_head: [u8; 32],
        control_record: Vec<u8>,
        device: [u8; 16],
    },
    Reseed {
        account_generation: u64,
    },
    ReseedConfirm,
    ReseedOverride,
    PurgeRequest,
    QuotaSet {
        quota_bytes: u64,
    },
    RetentionPolicySet {
        keep_generations: u64,
        keep_days: Option<u32>,
    },
    ReleaseEntryFloor {
        device: [u8; 16],
        entry: [u8; 16],
        rank: u64,
    },
    ReclaimUnknown {
        object_id: [u8; 16],
    },
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/lifecycle") {
        return None;
    }
    if req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .is_some()
    {
        return Some(typed_error(403, "account_jwt_required"));
    }
    if req
        .headers()
        .get(crate::auth::ATTESTATION_HEADER)
        .ok()
        .flatten()
        .is_some()
    {
        if let Err(response) = crate::auth::verify_request_attestation(req, &account_do.env).await {
            return Some(response);
        }
    }
    let request = match req.json::<LifecycleRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_lifecycle_request")),
    };
    let account_id = req.path().split('/').nth(2).and_then(hex_to_array::<16>);
    let Some(account_id) = account_id else {
        return Some(typed_error(400, "bad_account_id"));
    };
    let bindings = match &request {
        LifecycleRequest::GenesisCreate { control_record, .. } => {
            Some(genesis_bindings(control_record))
        }
        _ => None,
    };
    let effects = match lifecycle_effects(rows, account_id, request) {
        Ok(effects) => effects,
        Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => {
            return Some(typed_error(409, &code));
        }
        Err(error) => return Some(Response::error(error.to_string(), 500)),
    };
    let applied = match bindings {
        Some(bindings) => apply_control_append(rows, account_do, effects, bindings).await,
        None => apply_effects(rows, account_do, effects).await,
    };
    Some(match applied {
        Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
        Err(error) => Response::error(error.to_string(), 500),
    })
}

/// The key binding a genesis record establishes: its signer, under the
/// pseudonym it names. Empty for a record that does not verify, which
/// `lifecycle_effects` refuses before anything is written.
fn genesis_bindings(control_record: &[u8]) -> Vec<rows_sql::RosterKeyBinding> {
    engram_core::control::record_from_bytes(control_record)
        .and_then(|record| engram_core::control::verify_chain(&[record]).ok())
        .map(|projection| rows_sql::chain_bindings(&projection))
        .unwrap_or_default()
}

fn lifecycle_effects(
    rows: &impl AccountRows,
    account_id: [u8; 16],
    request: LifecycleRequest,
) -> std::result::Result<Vec<Effect>, RowsError> {
    let mut registers = rows.registers()?;
    match request {
        LifecycleRequest::GenesisCreate {
            account_generation,
            quota_bytes,
            control_head,
            control_record,
            device,
        } => {
            if rows.control_head()? != [0; 32] || !rows.roster()?.devices.is_empty() {
                return Err(RowsError::Conflict("genesis_exists".into()));
            }
            let record = engram_core::control::record_from_bytes(&control_record)
                .ok_or_else(|| RowsError::InvalidInput("control_record_malformed".into()))?;
            let projection = engram_core::control::verify_chain(&[record])
                .map_err(|_| RowsError::InvalidInput("control_record_invalid".into()))?;
            if projection.account_id != account_id
                || projection.head != control_head
                || projection.head_seq != 0
                || projection.devices.values().copied().collect::<Vec<_>>() != vec![device]
            {
                return Err(RowsError::InvalidInput("control_head_mismatch".into()));
            }
            registers.account_generation = account_generation;
            registers.quota_bytes = quota_bytes;
            Ok(vec![
                Effect::UpdateRegisters(registers),
                Effect::SetControlHead(control_head),
                Effect::InsertChain(rows_sql::ChainRow {
                    seq: 0,
                    wire: control_record,
                }),
                Effect::UpdateRoster(rows_sql::RosterState {
                    devices: vec![device],
                }),
            ])
        }
        LifecycleRequest::Reseed { account_generation } => {
            // The generation must advance by exactly one and fit in u32.
            // Worker-token mint, token verification and the module's sync all
            // narrow it to u32 and refuse anything larger, and a reseed can
            // never move it back down. Accepting any larger value would let a
            // single request (for example 2^32) stop every device minting a
            // token again, and with it the device-token purge sweep, with no
            // operation able to repair the account.
            let next = registers.account_generation.checked_add(1);
            if next != Some(account_generation) || u32::try_from(account_generation).is_err() {
                return Err(RowsError::Conflict(
                    "account_generation_must_advance_by_one".into(),
                ));
            }
            registers.account_generation = account_generation;
            Ok(vec![
                Effect::UpdateRegisters(registers),
                Effect::SetSessionReseedUnacked(true),
            ])
        }
        LifecycleRequest::ReseedConfirm | LifecycleRequest::ReseedOverride => {
            Ok(vec![Effect::SetSessionReseedUnacked(false)])
        }
        LifecycleRequest::PurgeRequest => {
            registers.purging = true;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
        LifecycleRequest::QuotaSet { quota_bytes } => {
            if quota_bytes < registers.used_bytes {
                return Err(RowsError::Conflict("quota_below_used_bytes".into()));
            }
            registers.quota_bytes = quota_bytes;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
        LifecycleRequest::RetentionPolicySet {
            keep_generations,
            keep_days,
        } => {
            if keep_generations == 0 {
                return Err(RowsError::InvalidInput("keep_generations_zero".into()));
            }
            if keep_days == Some(0) {
                return Err(RowsError::InvalidInput("keep_days_zero".into()));
            }
            registers.retention_keep_generations = keep_generations;
            registers.retention_keep_days = keep_days;
            // Apply the new policy on the next alarm rather than at the next
            // periodic demotion walk (CLOUD_PLANE_V2_RECLAMATION.md §7.4).
            Ok(vec![
                Effect::UpdateRegisters(registers),
                Effect::SetTask(rows_sql::TaskRow {
                    kind: rows_sql::TaskKind::Demotion,
                    cursor: None,
                    deadline: rows.request_time(),
                }),
            ])
        }
        LifecycleRequest::ReleaseEntryFloor {
            device,
            entry,
            rank,
        } => Ok(vec![Effect::SetFloorRelease {
            dev: device,
            entry,
            release: rows_sql::FloorRelease {
                rank,
                at: rows.request_time(),
            },
        }]),
        LifecycleRequest::ReclaimUnknown { object_id } => {
            let object = rows
                .object(&object_id)?
                .ok_or_else(|| RowsError::NotFound("object".into()))?;
            if object.state != ObjectState::ProtectedUnknown || object.refcount != 0 {
                return Err(RowsError::Conflict("object_not_unknown_candidate".into()));
            }
            Ok(vec![
                Effect::UpdateObjectState {
                    id: object_id,
                    state: ObjectState::DeletePending,
                },
                Effect::UpdateObjectUnreferencedSince {
                    id: object_id,
                    at: Some(rows.request_time()),
                },
            ])
        }
    }
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(status))
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{AccountRows, Effect, MemRows, ObjectRow, ObjectState};
    use super::{genesis_bindings, lifecycle_effects, LifecycleRequest};

    #[test]
    fn lifecycle_rows_cover_genesis_quota_retention_and_unknown_reclaim() {
        let mut rows = MemRows::new();
        let account = [0xAA; 16];
        let device_key = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &device_key,
            engram_core::control::RecordBody::Genesis {
                account_id: account,
                keyset_id: [0x22; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: [0x33; 32],
                bmk_commitment: [0x44; 32],
                wrapper_locator: [0x55; 32],
                ts: 1,
            },
        );
        let head = engram_core::control::record_hash(&record);
        let record = engram_core::control::record_to_bytes(&record);
        assert_eq!(
            genesis_bindings(&record),
            vec![super::rows_sql::RosterKeyBinding {
                pubkey: device_key.verifying_key().to_bytes(),
                device: [1; 16],
            }]
        );
        let effects = lifecycle_effects(
            &rows,
            account,
            LifecycleRequest::GenesisCreate {
                account_generation: 1,
                quota_bytes: 100,
                control_head: head,
                control_record: record,
                device: [1; 16],
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.control_head().unwrap(), head);
        assert_eq!(rows.roster().unwrap().devices, vec![[1; 16]]);
        assert_eq!(rows.chain_page(0, None).unwrap().rows.len(), 1);

        let effects = lifecycle_effects(
            &rows,
            account,
            LifecycleRequest::RetentionPolicySet {
                keep_generations: 3,
                keep_days: Some(7),
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.registers().unwrap().retention_keep_generations, 3);

        // Reseed advances the generation by exactly one; a jump, a repeat, or
        // a value past u32 (which would stop every device minting) is refused.
        let current = rows.registers().unwrap().account_generation;
        for refused in [current, current + 2, u64::from(u32::MAX) + 1, u64::MAX] {
            assert!(
                lifecycle_effects(
                    &rows,
                    account,
                    LifecycleRequest::Reseed {
                        account_generation: refused
                    }
                )
                .is_err(),
                "reseed to {refused} from {current} was accepted"
            );
        }
        let effects = lifecycle_effects(
            &rows,
            account,
            LifecycleRequest::Reseed {
                account_generation: current + 1,
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.registers().unwrap().account_generation, current + 1);
        let mut at_ceiling = rows.registers().unwrap();
        at_ceiling.account_generation = u64::from(u32::MAX);
        rows.apply(&[Effect::UpdateRegisters(at_ceiling)]).unwrap();
        assert!(
            lifecycle_effects(
                &rows,
                account,
                LifecycleRequest::Reseed {
                    account_generation: u64::from(u32::MAX) + 1
                }
            )
            .is_err(),
            "a reseed past u32::MAX was accepted even though it advances by one"
        );

        let unknown = ObjectRow {
            object_id: [2; 16],
            object_type: 1,
            state: ObjectState::ProtectedUnknown,
            wire_len: 4,
            wire_b3: [3; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: None,
            claim_expiry: None,
        };
        rows.apply(&[Effect::InsertObject(unknown)]).unwrap();
        let effects = lifecycle_effects(
            &rows,
            account,
            LifecycleRequest::ReclaimUnknown { object_id: [2; 16] },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            rows.object(&[2; 16]).unwrap().unwrap().state,
            ObjectState::DeletePending
        );
    }
}
