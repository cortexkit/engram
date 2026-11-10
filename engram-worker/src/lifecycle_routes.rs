//! Account lifecycle: `POST /a/:id/lifecycle`, account JWT only.
//!
//! Two operations run on the account JWT alone: `genesis_create` (which
//! already carries a device-signed genesis record) and `quota_set` when it
//! does not lower the quota. Everything that destroys backups or loosens a
//! protection (purge, retention, floor release, unknown-object reclaim, the
//! reseed family, lowering quota) arrives as `signed_act`: a control-chain
//! record whose body is `RecordBody::Lifecycle`, signed by a roster device or,
//! for `ReseedOverride`, by the recovery authority. A stolen login alone can
//! therefore no longer destroy an account.
//!
//! A signed act is verified, applied and appended in ONE storage transaction:
//! the record's parent must be the current head and its seq the next one, the
//! chain fold checks the signer, the effect is derived from the decoded record
//! (the request carries no other arguments), and the record becomes the new
//! head. A record can be applied once: after it lands, its parent is no longer
//! the head.

use super::*;
use crate::typed_error;
use engram_core::control::{ChainError, LifecycleAct, RecordBody, RosterState};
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
    /// Raise (or keep) the quota. Lowering needs a signed `QuotaLower`.
    QuotaSet { quota_bytes: u64 },
    /// A device-signed lifecycle record (control-record wire form). Nothing
    /// else in the request is read: the effect comes from the record.
    SignedAct { record: Vec<u8> },
}

/// Keep legacy retention/claim fixtures on the old object ledger rather than
/// marking them ready for generation sets. The deploy build never reads this
/// flag; test builds also require the `TEST_ROW_COUNTERS` runtime binding.
#[cfg(feature = "test-hooks")]
fn old_plan_genesis_requested(body: &serde_json::Value, hooks_enabled: bool) -> bool {
    hooks_enabled
        && body["operation"] == "genesis_create"
        && body["test_old_plan"].as_bool() == Some(true)
}

#[cfg(all(test, feature = "test-hooks"))]
#[test]
fn old_plan_genesis_requires_an_explicit_flag_and_runtime_test_gate() {
    let body = serde_json::json!({"operation":"genesis_create", "test_old_plan":true});
    assert!(old_plan_genesis_requested(&body, true));
    assert!(!old_plan_genesis_requested(&body, false));
    assert!(!old_plan_genesis_requested(
        &serde_json::json!({"operation":"genesis_create"}),
        true
    ));
    assert!(!old_plan_genesis_requested(
        &serde_json::json!({"operation":"genesis_create", "test_old_plan":"true"}),
        true
    ));
    assert!(!old_plan_genesis_requested(
        &serde_json::json!({"operation":"quota_set", "test_old_plan":true}),
        true
    ));
}

/// Operations that used to run on the account JWT alone and now need a signed
/// record. Named so a caller still sending them gets a refusal that says what
/// is missing rather than a parse error.
const RECORD_REQUIRED_OPERATIONS: &[&str] = &[
    "purge_request",
    "retention_policy_set",
    "release_entry_floor",
    "release_entry_floors",
    "reclaim_unknown",
    "reseed",
    "reseed_confirm",
    "reseed_override",
    "quota_lower",
];

/// The refusal code for a destructive operation sent without a signed record.
pub(crate) const RECORD_REQUIRED: &str = "lifecycle_record_required";
/// The refusal code for a record whose signer may not sign that act.
pub(crate) const SIGNER_UNAUTHORIZED: &str = "lifecycle_signer_unauthorized";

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
    let attestation = if req
        .headers()
        .get(crate::auth::ATTESTATION_HEADER)
        .ok()
        .flatten()
        .is_some()
    {
        match crate::auth::verify_request_attestation(req, &account_do.env).await {
            Ok(attestation) => attestation,
            Err(response) => return Some(response),
        }
    } else {
        None
    };
    let body = match req.json::<serde_json::Value>().await {
        Ok(body) => body,
        Err(_) => return Some(typed_error(400, "malformed_lifecycle_request")),
    };
    if body
        .get("operation")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|operation| RECORD_REQUIRED_OPERATIONS.contains(&operation))
    {
        return Some(typed_error(403, RECORD_REQUIRED));
    }
    #[cfg(feature = "test-hooks")]
    let initialize_v3 =
        !old_plan_genesis_requested(&body, crate::test_hooks_enabled(&account_do.env));
    #[cfg(not(feature = "test-hooks"))]
    let initialize_v3 = true;
    let request = match serde_json::from_value::<LifecycleRequest>(body) {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_lifecycle_request")),
    };
    match rows.account_exists() {
        Ok(false) if !matches!(&request, LifecycleRequest::GenesisCreate { .. }) => {
            return Some(typed_error(404, "account_not_found"));
        }
        Err(error) => return Some(crate::internal_error("lifecycle existence", &error)),
        _ => {}
    }
    let account_id = req.path().split('/').nth(2).and_then(hex_to_array::<16>);
    let Some(account_id) = account_id else {
        return Some(typed_error(400, "bad_account_id"));
    };
    if let LifecycleRequest::SignedAct { record } = request {
        let backup_wipe = engram_core::control::record_from_bytes(&record).is_some_and(|record| {
            matches!(record.body, RecordBody::Lifecycle(LifecycleAct::BackupWipe))
        });
        if backup_wipe {
            if let Err(error) = crate::v3::wipe::arm(account_do).await {
                return Some(Err(error));
            }
        }
        // Verify, derive, apply and append inside one transaction, so the
        // head the record was checked against is the head it moves.
        let cache = std::rc::Rc::clone(&account_do.verified_fold);
        let applied = account_do
            .in_row_transaction(rows, move |write_rows| {
                let (effects, new_head) =
                    signed_act_effects_cached(&*write_rows, &record, Some(&cache))?;
                write_rows.apply(&effects)?;
                if backup_wipe {
                    crate::v3::wipe::begin_backup_wipe(write_rows)?;
                }
                Ok(new_head)
            })
            .await;
        return Some(match applied {
            Ok(new_head) => Response::from_json(&serde_json::json!({
                "applied": true,
                "control_head": hex(&new_head),
            })),
            Err(error) => refusal(error),
        });
    }
    if let LifecycleRequest::GenesisCreate { control_record, .. } = &request {
        if let Err(code) = genesis_attestation_binding(
            attestation.as_ref(),
            crate::auth::attestation_enforced(&account_do.env),
            account_id,
            control_record,
        ) {
            return Some(typed_error(403, code));
        }
    }
    let bindings = match &request {
        LifecycleRequest::GenesisCreate { control_record, .. } => {
            Some(genesis_bindings(control_record))
        }
        _ => None,
    };
    let effects = match lifecycle_effects(rows, account_id, request) {
        Ok(effects) => effects,
        Err(error) => return Some(refusal(error)),
    };
    let applied = match bindings {
        Some(bindings) => apply_genesis(rows, account_do, effects, bindings, initialize_v3).await,
        None => apply_effects(rows, account_do, effects).await,
    };
    Some(match applied {
        Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
        Err(RowsError::Conflict(code)) => typed_error(409, &code),
        Err(error) => crate::internal_error("lifecycle", &error),
    })
}

/// Set readiness when a new account is initialized, separately from ordinary
/// register updates so a stale legacy register value can never clear it.
async fn apply_genesis<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
    bindings: Vec<rows_sql::RosterKeyBinding>,
    initialize_v3: bool,
) -> std::result::Result<(), RowsError> {
    account_do
        .in_ownership_transaction(rows, move |write_rows| {
            write_rows.apply(&effects)?;
            write_rows.replace_roster_bindings(&bindings)?;
            if initialize_v3 {
                crate::v3::store::SqlStore::new(write_rows)
                    .map_err(|e| RowsError::Storage(e.code().into()))?;
                write_rows
                    .counting()
                    .exec_direct("UPDATE v2_registers SET v3_ready=1 WHERE id=1", &[])
                    .map_err(RowsError::Storage)?;
            }
            Ok(())
        })
        .await
}

/// Render a refusal as `{"code": ...}`: 403 when the credential or signer is
/// not enough, 400 for invalid input, 404 for missing rows, 409 for conflicts,
/// and 500 for storage failures.
fn refusal(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code) => {
            let status = if code == RECORD_REQUIRED || code == SIGNER_UNAUTHORIZED {
                403
            } else {
                409
            };
            typed_error(status, &code)
        }
        RowsError::InvalidInput(code) => typed_error(400, &code),
        RowsError::NotFound(code) => typed_error(404, &code),
        error => crate::internal_error("lifecycle", &error),
    }
}

/// The key binding a genesis record establishes: its signer, under the
/// pseudonym it names. Empty for a record that does not verify, which
/// `lifecycle_effects` refuses before anything is written.
fn genesis_bindings(control_record: &[u8]) -> Vec<rows_sql::RosterKeyBinding> {
    engram_core::control::record_from_bytes(control_record)
        .and_then(|record| engram_core::control::verify_append(&[], &record).ok())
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
            crate::bounded_sql_integer(quota_bytes)
                .map_err(|code| RowsError::InvalidInput(code.into()))?;
            u32::try_from(account_generation)
                .map_err(|_| RowsError::InvalidInput("account_generation_overflow".into()))?;
            if rows.control_head()? != [0; 32] || !rows.roster()?.devices.is_empty() {
                return Err(RowsError::Conflict("genesis_exists".into()));
            }
            let record = engram_core::control::record_from_bytes(&control_record)
                .ok_or_else(|| RowsError::InvalidInput("control_record_malformed".into()))?;
            let projection = engram_core::control::verify_append(&[], &record)
                .map_err(|_| RowsError::InvalidInput("control_record_invalid".into()))?;
            if projection.account_id != account_id
                || projection.head != control_head
                || projection.head_seq != 0
                || projection.devices.values().copied().collect::<Vec<_>>() != vec![device]
            {
                return Err(RowsError::InvalidInput("control_head_mismatch".into()));
            }
            registers.account_generation = account_generation;
            getrandom::getrandom(&mut registers.account_incarnation)
                .map_err(|error| RowsError::Storage(error.to_string()))?;
            registers.quota_bytes = quota_bytes;
            // Bootstrap uploads precede quota enrollment; charge those accepted
            // bytes now, without discarding any starting usage in the registers.
            // `quota_bytes` is the account's fixed storage safety ceiling, not
            // a plan allowance; see `rows_sql::STORAGE_CEILING_EXCEEDED`. A
            // stored 0 means the default ceiling, exactly as publish
            // reservations read it; the stored value itself stays 0.
            let ceiling = rows_sql::effective_quota(quota_bytes);
            let used_bytes = registers.used_bytes;
            let bootstrap_bytes = rows.wrapper_totals()?.1;
            let Some(charged) = used_bytes
                .checked_add(bootstrap_bytes)
                .filter(|charged| *charged <= ceiling)
            else {
                rows_sql::log_storage_ceiling(
                    &hex(&account_id),
                    ceiling,
                    used_bytes,
                    bootstrap_bytes,
                );
                return Err(RowsError::Conflict(
                    rows_sql::STORAGE_CEILING_EXCEEDED.into(),
                ));
            };
            registers.used_bytes = charged;
            registers.wrapper_bytes += bootstrap_bytes;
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
        LifecycleRequest::QuotaSet { quota_bytes } => {
            crate::bounded_sql_integer(quota_bytes)
                .map_err(|code| RowsError::InvalidInput(code.into()))?;
            // Lowering the quota to `used_bytes` stops every publish, so it
            // needs a device signature (`QuotaLower`). Raising does not.
            if quota_bytes < registers.quota_bytes {
                return Err(RowsError::Conflict(RECORD_REQUIRED.into()));
            }
            registers.quota_bytes = quota_bytes;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
        LifecycleRequest::SignedAct { .. } => Err(RowsError::InvalidInput(
            "signed_act_outside_transaction".into(),
        )),
    }
}

/// Verify a signed lifecycle record against the stored chain and return the
/// effects that apply it and append it, plus the new control head.
///
/// Refusals: `control_record_malformed`, `lifecycle_record_expected` (a
/// control record of another type), `control_head_mismatch` (stale parent,
/// including a replay of a record that already landed),
/// `control_sequence_conflict`, `lifecycle_signer_unauthorized`,
/// `control_record_invalid`, and the per-act refusals in `act_effects`.
#[cfg(test)]
fn signed_act_effects(
    rows: &impl AccountRows,
    wire: &[u8],
) -> std::result::Result<(Vec<Effect>, [u8; 32]), RowsError> {
    signed_act_effects_cached(rows, wire, None)
}

fn signed_act_effects_cached(
    rows: &impl AccountRows,
    wire: &[u8],
    cache: Option<&VerifiedFoldCache>,
) -> std::result::Result<(Vec<Effect>, [u8; 32]), RowsError> {
    let record = engram_core::control::record_from_bytes(wire)
        .ok_or_else(|| RowsError::InvalidInput("control_record_malformed".into()))?;
    crate::bounded_sql_integer(record.seq).map_err(|code| RowsError::InvalidInput(code.into()))?;
    let RecordBody::Lifecycle(act) = &record.body else {
        return Err(RowsError::InvalidInput("lifecycle_record_expected".into()));
    };
    let head = rows.control_head()?;
    if head == [0; 32] {
        return Err(RowsError::Conflict("genesis_missing".into()));
    }
    if record.parent != head {
        return Err(RowsError::Conflict("control_head_mismatch".into()));
    }
    let mut fold = verified_fold(rows, cache)?;
    if record.seq != fold.state().head_seq + 1 {
        return Err(RowsError::Conflict("control_sequence_conflict".into()));
    }
    let roster = fold.state().clone();
    // The fold is the signer check: roster device for every act, the current
    // recovery authority for `ReseedOverride`.
    fold.push_new(&record).map_err(|error| match error {
        ChainError::UnauthorizedSigner { .. } | ChainError::BadSignature { .. } => {
            RowsError::Conflict(SIGNER_UNAUTHORIZED.into())
        }
        ChainError::ParentMismatch { .. } => RowsError::Conflict("control_head_mismatch".into()),
        ChainError::SeqGap { .. } => RowsError::Conflict("control_sequence_conflict".into()),
        _ => RowsError::InvalidInput("control_record_invalid".into()),
    })?;
    let new_head = fold.state().head;
    if let Some(cache) = cache {
        cache.remember(rows.registers()?.account_generation, fold);
    }
    let mut effects = act_effects(rows, act, &roster, &record.signer_pubkey)?;
    effects.push(Effect::SetControlHead(new_head));
    effects.push(Effect::InsertChain(rows_sql::ChainRow {
        seq: record.seq,
        wire: wire.to_vec(),
    }));
    Ok((effects, new_head))
}

/// The state change one verified act makes, derived only from its fields.
/// `roster` is the chain's roster before the act; `signer` has already been
/// authorised by the chain fold.
fn act_effects(
    rows: &impl AccountRows,
    act: &LifecycleAct,
    roster: &RosterState,
    signer: &[u8; 32],
) -> std::result::Result<Vec<Effect>, RowsError> {
    let mut registers = rows.registers()?;
    let current_generation = registers.account_generation;
    let refuse = |code: &str| Err(RowsError::Conflict(code.into()));
    let integers: Vec<u64> = match act {
        LifecycleAct::BackupWipe => Vec::new(),
        LifecycleAct::QuotaLower { quota_bytes } => vec![*quota_bytes],
        LifecycleAct::RetentionPolicySet {
            keep_generations, ..
        } => vec![*keep_generations],
        LifecycleAct::ReleaseEntryFloors { floors } => {
            floors.iter().map(|floor| floor.rank).collect()
        }
        _ => Vec::new(),
    };
    for value in integers {
        crate::bounded_sql_integer(value).map_err(|code| RowsError::InvalidInput(code.into()))?;
    }
    match act {
        LifecycleAct::BackupWipe => crate::v3::wipe::lifecycle(rows, act),
        LifecycleAct::PurgeRequest => {
            registers.purging = true;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
        LifecycleAct::RetentionPolicySet { .. } | LifecycleAct::ReleaseEntryFloors { .. } => {
            crate::v3::retention::lifecycle(rows, act)
        }
        LifecycleAct::ReclaimUnknown { objects } => {
            // All or nothing: one ineligible object refuses the whole batch.
            let mut effects = Vec::with_capacity(objects.len() * 2);
            for object_id in objects {
                let object = rows
                    .object(object_id)?
                    .ok_or_else(|| RowsError::NotFound("object_not_found".into()))?;
                if object.state != ObjectState::ProtectedUnknown || object.refcount != 0 {
                    return refuse("object_not_unknown_candidate");
                }
                effects.push(Effect::UpdateObjectState {
                    id: *object_id,
                    state: ObjectState::DeletePending,
                });
                effects.push(Effect::UpdateObjectUnreferencedSince {
                    id: *object_id,
                    at: Some(rows.request_time()),
                });
            }
            Ok(effects)
        }
        LifecycleAct::Reseed { account_generation } => {
            // The generation must advance by exactly one. Worker-token mint,
            // token verification and the module's sync all narrow it to u32
            // (the act's field type), and a reseed can never move it back
            // down, so a larger jump could never be undone.
            if current_generation.checked_add(1) != Some(u64::from(*account_generation)) {
                return refuse("account_generation_must_advance_by_one");
            }
            registers.account_generation = u64::from(*account_generation);
            // Every other unrevoked roster device must confirm before writes
            // reopen. The signer has, by signing, already confirmed itself.
            let pending = roster
                .devices
                .iter()
                .filter(|(pubkey, _)| *pubkey != signer)
                .map(|(_, device)| *device)
                .collect();
            Ok(vec![
                Effect::UpdateRegisters(registers),
                Effect::SetReseedPending(pending),
            ])
        }
        LifecycleAct::ReseedConfirm { account_generation } => {
            if u64::from(*account_generation) != current_generation {
                return refuse("reseed_generation_mismatch");
            }
            let Some(own) = roster.devices.get(signer) else {
                return refuse(SIGNER_UNAUTHORIZED);
            };
            let mut pending = rows.reseed_pending()?;
            if pending.is_empty() && rows.session_reseed_unacked()? {
                // A freeze set before per-device confirmation existed has no
                // recorded set of devices; any roster device's confirmation
                // lifts it, as it did then.
                return Ok(vec![Effect::SetReseedPending(Vec::new())]);
            }
            let before = pending.len();
            pending.retain(|device| device != own);
            if pending.len() == before {
                return refuse("reseed_confirm_not_pending");
            }
            Ok(vec![Effect::SetReseedPending(pending)])
        }
        LifecycleAct::ReseedOverride {
            account_generation,
            devices,
        } => {
            if u64::from(*account_generation) != current_generation {
                return refuse("reseed_generation_mismatch");
            }
            let mut pending = rows.reseed_pending()?;
            if devices.iter().any(|device| !pending.contains(device)) {
                return refuse("reseed_override_not_pending");
            }
            pending.retain(|device| !devices.contains(device));
            Ok(vec![Effect::SetReseedPending(pending)])
        }
        LifecycleAct::QuotaLower { quota_bytes } => {
            if *quota_bytes >= registers.quota_bytes {
                return refuse("quota_lower_must_lower");
            }
            if *quota_bytes < registers.used_bytes {
                return refuse("quota_below_used_bytes");
            }
            registers.quota_bytes = *quota_bytes;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{AccountRows, Effect, MemRows, ObjectRow, ObjectState, RowsError};
    use super::{genesis_bindings, lifecycle_effects, signed_act_effects, LifecycleRequest};
    use ed25519_dalek::SigningKey;
    use engram_core::control::{
        record_hash, record_to_bytes, sign_record, EntryFloor, LifecycleAct, RecordBody,
    };

    const ACCOUNT: [u8; 16] = [0xAA; 16];

    struct Fixture {
        rows: MemRows,
        device: SigningKey,
        second: SigningKey,
        recovery: SigningKey,
        seq: u64,
    }

    fn conflict(result: Result<(Vec<Effect>, [u8; 32]), RowsError>) -> String {
        match result {
            Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => code,
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn genesis_generation_is_u32_bounded() {
        let device = SigningKey::from_bytes(&[0x11; 32]);
        let record = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: ACCOUNT,
                keyset_id: [0x22; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[0x33; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [0x44; 32],
                wrapper_locator: [0x55; 32],
                ts: 1,
            },
        );
        for generation in [u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
            let result = lifecycle_effects(
                &MemRows::new(),
                ACCOUNT,
                LifecycleRequest::GenesisCreate {
                    account_generation: generation,
                    quota_bytes: 100,
                    control_head: record_hash(&record),
                    control_record: record_to_bytes(&record),
                    device: [1; 16],
                },
            );
            if generation <= u32::MAX as u64 {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert!(
                    matches!(result, Err(RowsError::InvalidInput(ref code)) if code == "account_generation_overflow"),
                    "{result:?}"
                );
            }
        }
    }

    /// Genesis with a stored quota of 0 charges bootstrap wrappers against the
    /// default 10 GiB ceiling, as publish reservations read it: bootstrap
    /// bytes that land exactly on that ceiling are charged and the stored
    /// quota stays 0, while one byte more is refused at the ceiling.
    #[test]
    fn zero_quota_genesis_charges_bootstrap_wrappers_against_the_default_ceiling() {
        use super::rows_sql::{effective_quota, WrapperRow, DEFAULT_QUOTA_BYTES};
        assert_eq!(effective_quota(0), DEFAULT_QUOTA_BYTES);
        let device = SigningKey::from_bytes(&[0x11; 32]);
        let record = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: ACCOUNT,
                keyset_id: [0x22; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: SigningKey::from_bytes(&[0x33; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [0x44; 32],
                wrapper_locator: [0x55; 32],
                ts: 1,
            },
        );
        // An account that already holds `used_bytes` and one bootstrap
        // wrapper of `wrapper_len` bytes, then asks for genesis with quota 0.
        let genesis = |used_bytes: u64, wrapper_len: u64| {
            let mut rows = MemRows::new();
            let mut registers = rows.registers().unwrap();
            registers.used_bytes = used_bytes;
            rows.apply(&[
                Effect::UpdateRegisters(registers),
                Effect::UpsertWrapper(WrapperRow {
                    locator: [0x55; 32],
                    wire_b3: [0x66; 32],
                    wire_len: wrapper_len,
                }),
            ])
            .unwrap();
            lifecycle_effects(
                &rows,
                ACCOUNT,
                LifecycleRequest::GenesisCreate {
                    account_generation: 1,
                    quota_bytes: 0,
                    control_head: record_hash(&record),
                    control_record: record_to_bytes(&record),
                    device: [1; 16],
                },
            )
        };
        let charged = |result: Result<Vec<Effect>, RowsError>| match result {
            Ok(effects) => match effects.first() {
                Some(Effect::UpdateRegisters(registers)) => {
                    assert_eq!(registers.quota_bytes, 0, "stored quota stays 0");
                    registers.used_bytes
                }
                other => panic!("expected a register update first, got {other:?}"),
            },
            Err(error) => panic!("genesis refused: {error:?}"),
        };
        assert_eq!(charged(genesis(0, 192)), 192);
        assert_eq!(
            charged(genesis(DEFAULT_QUOTA_BYTES - 192, 192)),
            DEFAULT_QUOTA_BYTES
        );
        assert_eq!(
            genesis(DEFAULT_QUOTA_BYTES - 192, 193),
            Err(RowsError::Conflict(
                super::rows_sql::STORAGE_CEILING_EXCEEDED.into()
            ))
        );
    }

    impl Fixture {
        /// A genesis account; with `two_devices`, a second roster device.
        fn new(two_devices: bool) -> Self {
            let mut rows = MemRows::new();
            let device = SigningKey::from_bytes(&[0x11; 32]);
            let second = SigningKey::from_bytes(&[0x12; 32]);
            let recovery = SigningKey::from_bytes(&[0x13; 32]);
            let record = sign_record(
                [0; 32],
                0,
                &device,
                RecordBody::Genesis {
                    account_id: ACCOUNT,
                    keyset_id: [0x22; 16],
                    device_pseudonym: [1; 16],
                    recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                    bmk_commitment: [0x44; 32],
                    wrapper_locator: [0x55; 32],
                    ts: 1,
                },
            );
            let head = record_hash(&record);
            let wire = record_to_bytes(&record);
            assert_eq!(genesis_bindings(&wire).len(), 1);
            let effects = lifecycle_effects(
                &rows,
                ACCOUNT,
                LifecycleRequest::GenesisCreate {
                    account_generation: 1,
                    quota_bytes: 100,
                    control_head: head,
                    control_record: wire,
                    device: [1; 16],
                },
            )
            .unwrap();
            rows.apply(&effects).unwrap();
            let mut fixture = Self {
                rows,
                device,
                second,
                recovery,
                seq: 1,
            };
            if two_devices {
                let add = sign_record(
                    head,
                    1,
                    &fixture.device,
                    RecordBody::RosterAdd {
                        new_pubkey: fixture.second.verifying_key().to_bytes(),
                        device_pseudonym: [2; 16],
                        ts: 2,
                    },
                );
                fixture
                    .rows
                    .apply(&[
                        Effect::SetControlHead(record_hash(&add)),
                        Effect::InsertChain(super::rows_sql::ChainRow {
                            seq: 1,
                            wire: record_to_bytes(&add),
                        }),
                        Effect::UpdateRoster(super::rows_sql::RosterState {
                            devices: vec![[1; 16], [2; 16]],
                        }),
                    ])
                    .unwrap();
                fixture.seq = 2;
            }
            fixture
        }

        fn sign(&self, key: &SigningKey, act: LifecycleAct) -> Vec<u8> {
            record_to_bytes(&sign_record(
                self.rows.control_head().unwrap(),
                self.seq,
                key,
                RecordBody::Lifecycle(act),
            ))
        }

        fn land(&mut self, wire: &[u8]) -> Result<(), String> {
            let (effects, head) =
                signed_act_effects(&self.rows, wire).map_err(|error| match error {
                    RowsError::Conflict(code)
                    | RowsError::InvalidInput(code)
                    | RowsError::NotFound(code) => code,
                    other => other.to_string(),
                })?;
            self.rows.apply(&effects).unwrap();
            assert_eq!(self.rows.control_head().unwrap(), head);
            self.seq += 1;
            Ok(())
        }
    }

    /// A signed retention act is applied from the record's own fields and the
    /// record becomes the chain head; the same record sent again is refused
    /// because its parent is no longer the head.
    #[test]
    fn signed_retention_applies_record_fields_appends_and_refuses_replay() {
        let mut fixture = Fixture::new(false);
        let wire = fixture.sign(
            &fixture.device,
            LifecycleAct::RetentionPolicySet {
                keep_generations: 3,
                keep_days: Some(7),
            },
        );
        fixture.land(&wire).unwrap();
        let registers = fixture.rows.registers().unwrap();
        assert_eq!(registers.retention_keep_generations, 3);
        assert_eq!(registers.retention_keep_days, Some(7));
        let chain = fixture.rows.chain_page(0, None).unwrap().rows;
        assert_eq!(chain.last().unwrap().wire, wire, "record appended verbatim");
        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &wire)),
            "control_head_mismatch",
            "a replayed record must be refused"
        );
    }

    #[test]
    fn backup_wipe_unauthorized_signer_preserves_chain_and_registers() {
        let mut fixture = Fixture::new(false);
        let chain = fixture.rows.chain_page(0, None).unwrap().rows;
        let head = fixture.rows.control_head().unwrap();
        let registers = fixture.rows.registers().unwrap();
        let outsider = SigningKey::from_bytes(&[0x77; 32]);
        let wire = fixture.sign(&outsider, LifecycleAct::BackupWipe);

        assert_eq!(fixture.land(&wire), Err(super::SIGNER_UNAUTHORIZED.into()));
        assert_eq!(fixture.rows.chain_page(0, None).unwrap().rows, chain);
        assert_eq!(fixture.rows.control_head().unwrap(), head);
        assert_eq!(fixture.rows.registers().unwrap(), registers);
    }

    /// A record signed by a key outside the roster, a record on a stale
    /// parent, a non-lifecycle record, and a recovery-authority signature on a
    /// roster-only act are all refused before any effect exists.
    #[test]
    fn signed_act_refusals() {
        let fixture = Fixture::new(false);
        let outsider = SigningKey::from_bytes(&[0x77; 32]);
        let purge = fixture.sign(&outsider, LifecycleAct::PurgeRequest);
        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &purge)),
            super::SIGNER_UNAUTHORIZED
        );
        let purge = fixture.sign(&fixture.recovery, LifecycleAct::PurgeRequest);
        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &purge)),
            super::SIGNER_UNAUTHORIZED
        );
        let stale = record_to_bytes(&sign_record(
            [0x99; 32],
            1,
            &fixture.device,
            RecordBody::Lifecycle(LifecycleAct::PurgeRequest),
        ));
        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &stale)),
            "control_head_mismatch"
        );
        let wrong_seq = record_to_bytes(&sign_record(
            fixture.rows.control_head().unwrap(),
            5,
            &fixture.device,
            RecordBody::Lifecycle(LifecycleAct::PurgeRequest),
        ));
        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &wrong_seq)),
            "control_sequence_conflict"
        );
        let roster = record_to_bytes(&sign_record(
            fixture.rows.control_head().unwrap(),
            1,
            &fixture.device,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 1,
            },
        ));
        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &roster)),
            "lifecycle_record_expected"
        );
        assert!(!fixture.rows.registers().unwrap().purging);
    }

    /// Lowering the quota on the account JWT alone is refused; raising is
    /// not. A signed `QuotaLower` lowers, but never below `used_bytes`.
    #[test]
    fn quota_lowering_needs_a_signed_record() {
        let mut fixture = Fixture::new(false);
        assert!(matches!(
            lifecycle_effects(
                &fixture.rows,
                ACCOUNT,
                LifecycleRequest::QuotaSet { quota_bytes: 50 }
            ),
            Err(RowsError::Conflict(code)) if code == super::RECORD_REQUIRED
        ));
        let raised = lifecycle_effects(
            &fixture.rows,
            ACCOUNT,
            LifecycleRequest::QuotaSet { quota_bytes: 200 },
        )
        .unwrap();
        fixture.rows.apply(&raised).unwrap();
        let mut registers = fixture.rows.registers().unwrap();
        registers.used_bytes = 60;
        fixture
            .rows
            .apply(&[Effect::UpdateRegisters(registers)])
            .unwrap();
        let below_used = fixture.sign(
            &fixture.device,
            LifecycleAct::QuotaLower { quota_bytes: 50 },
        );
        assert_eq!(
            fixture.land(&below_used),
            Err("quota_below_used_bytes".into())
        );
        let lower = fixture.sign(
            &fixture.device,
            LifecycleAct::QuotaLower { quota_bytes: 80 },
        );
        fixture.land(&lower).unwrap();
        assert_eq!(fixture.rows.registers().unwrap().quota_bytes, 80);
    }

    /// Reseed advances the generation by exactly one; the device that signed
    /// it is confirmed, every other roster device must confirm itself for the
    /// current generation, and only the recovery authority may confirm a
    /// device on its behalf.
    #[test]
    fn reseed_freezes_until_each_other_device_confirms_or_is_overridden() {
        let mut fixture = Fixture::new(true);
        for refused in [1, 3, u32::MAX] {
            let wire = fixture.sign(
                &fixture.device,
                LifecycleAct::Reseed {
                    account_generation: refused,
                },
            );
            assert_eq!(
                fixture.land(&wire),
                Err("account_generation_must_advance_by_one".into()),
                "reseed to {refused} from 1 was accepted"
            );
        }
        let reseed = fixture.sign(
            &fixture.device,
            LifecycleAct::Reseed {
                account_generation: 2,
            },
        );
        fixture.land(&reseed).unwrap();
        assert_eq!(fixture.rows.registers().unwrap().account_generation, 2);
        assert!(fixture.rows.session_reseed_unacked().unwrap());
        assert_eq!(fixture.rows.reseed_pending().unwrap(), vec![[2; 16]]);

        // The reseed signer is not pending, so its confirmation is refused
        // and writes stay frozen.
        let own = fixture.sign(
            &fixture.device,
            LifecycleAct::ReseedConfirm {
                account_generation: 2,
            },
        );
        assert_eq!(fixture.land(&own), Err("reseed_confirm_not_pending".into()));
        assert!(fixture.rows.session_reseed_unacked().unwrap());
        // A confirmation for another generation is refused.
        let stale = fixture.sign(
            &fixture.second,
            LifecycleAct::ReseedConfirm {
                account_generation: 1,
            },
        );
        assert_eq!(
            fixture.land(&stale),
            Err("reseed_generation_mismatch".into())
        );
        // A roster device cannot override another.
        let override_by_device = fixture.sign(
            &fixture.device,
            LifecycleAct::ReseedOverride {
                account_generation: 2,
                devices: vec![[2; 16]],
            },
        );
        assert_eq!(
            fixture.land(&override_by_device),
            Err(super::SIGNER_UNAUTHORIZED.into())
        );
        assert!(fixture.rows.session_reseed_unacked().unwrap());
        let confirm = fixture.sign(
            &fixture.second,
            LifecycleAct::ReseedConfirm {
                account_generation: 2,
            },
        );
        fixture.land(&confirm).unwrap();
        assert!(!fixture.rows.session_reseed_unacked().unwrap());

        // Second round: the recovery authority overrides the second device.
        let reseed = fixture.sign(
            &fixture.device,
            LifecycleAct::Reseed {
                account_generation: 3,
            },
        );
        fixture.land(&reseed).unwrap();
        assert!(fixture.rows.session_reseed_unacked().unwrap());
        let not_pending = fixture.sign(
            &fixture.recovery,
            LifecycleAct::ReseedOverride {
                account_generation: 3,
                devices: vec![[1; 16]],
            },
        );
        assert_eq!(
            fixture.land(&not_pending),
            Err("reseed_override_not_pending".into())
        );
        let overridden = fixture.sign(
            &fixture.recovery,
            LifecycleAct::ReseedOverride {
                account_generation: 3,
                devices: vec![[2; 16]],
            },
        );
        fixture.land(&overridden).unwrap();
        assert!(!fixture.rows.session_reseed_unacked().unwrap());
        assert!(fixture.rows.reseed_pending().unwrap().is_empty());
    }

    /// A freeze recorded before per-device confirmation existed (the flag set,
    /// no pending set) is lifted by any roster device's confirmation.
    #[test]
    fn legacy_reseed_freeze_is_lifted_by_one_confirmation() {
        let mut fixture = Fixture::new(false);
        fixture.rows.session_reseed_unacknowledged = true;
        let confirm = fixture.sign(
            &fixture.device,
            LifecycleAct::ReseedConfirm {
                account_generation: 1,
            },
        );
        fixture.land(&confirm).unwrap();
        assert!(!fixture.rows.session_reseed_unacked().unwrap());
    }

    /// Batched acts: every named floor is released and every named unknown
    /// object is queued; one ineligible object refuses the whole batch.
    #[test]
    fn batched_floor_release_and_unknown_reclaim() {
        let mut fixture = Fixture::new(false);
        let floors = vec![
            EntryFloor {
                device: [1; 16],
                entry: [5; 16],
                rank: 4,
            },
            EntryFloor {
                device: [1; 16],
                entry: [6; 16],
                rank: 4,
            },
        ];
        let release = fixture.sign(
            &fixture.device,
            LifecycleAct::ReleaseEntryFloors {
                floors: floors.clone(),
            },
        );
        fixture.land(&release).unwrap();
        for floor in &floors {
            assert_eq!(
                fixture
                    .rows
                    .floor_release(&floor.device, &floor.entry)
                    .unwrap()
                    .map(|release| release.rank),
                Some(4)
            );
        }

        let unknown = |id: u8, state| ObjectRow {
            object_id: [id; 16],
            object_type: 1,
            state,
            wire_len: 4,
            wire_b3: [3; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: None,
            claim_expiry: None,
        };
        fixture
            .rows
            .apply(&[
                Effect::InsertObject(unknown(2, ObjectState::ProtectedUnknown)),
                Effect::InsertObject(unknown(3, ObjectState::ProtectedUnknown)),
                Effect::InsertObject(unknown(4, ObjectState::Live)),
            ])
            .unwrap();
        let mixed = fixture.sign(
            &fixture.device,
            LifecycleAct::ReclaimUnknown {
                objects: vec![[2; 16], [4; 16]],
            },
        );
        assert_eq!(
            fixture.land(&mixed),
            Err("object_not_unknown_candidate".into())
        );
        assert_eq!(
            fixture.rows.object(&[2; 16]).unwrap().unwrap().state,
            ObjectState::ProtectedUnknown
        );
        let reclaim = fixture.sign(
            &fixture.device,
            LifecycleAct::ReclaimUnknown {
                objects: vec![[2; 16], [3; 16]],
            },
        );
        fixture.land(&reclaim).unwrap();
        for id in [2, 3] {
            assert_eq!(
                fixture.rows.object(&[id; 16]).unwrap().unwrap().state,
                ObjectState::DeletePending
            );
        }
    }
}

fn genesis_attestation_binding(
    attestation: Option<&engram_core::jwt::Attestation>,
    enforced: bool,
    account: [u8; 16],
    wire: &[u8],
) -> std::result::Result<(), &'static str> {
    let Some(attestation) = attestation else {
        return if enforced {
            Err("engram_enable_attestation_required")
        } else {
            Ok(())
        };
    };
    let mismatch = "engram_enable_attestation_binding_mismatch";
    let record = engram_core::control::record_from_bytes(wire).ok_or(mismatch)?;
    let engram_core::control::RecordBody::Genesis {
        account_id,
        wrapper_locator,
        ..
    } = &record.body
    else {
        return Err(mismatch);
    };
    // The attested record hash binds the signing device, recovery key and all
    // genesis fields; wrapper ciphertext is bound separately on wrapper PUT.
    if *account_id != account
        || crate::auth::account_hex_from_sub(&attestation.sub).as_deref()
            != Some(hex(&account).as_str())
        || attestation.genesis_hash != engram_core::control::record_hash(&record)
        || attestation.wrapper_locator != *wrapper_locator
    {
        return Err(mismatch);
    }
    Ok(())
}

#[cfg(test)]
mod attestation_tests {
    use super::genesis_attestation_binding;
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    use engram_core::jwt::Attestation;
    #[test]
    fn genesis_requires_a_bound_attestation_when_enforced() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let record = sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: [2; 16],
                keyset_id: [3; 16],
                device_pseudonym: [4; 16],
                recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[5; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [6; 32],
                wrapper_locator: [7; 32],
                ts: 1,
            },
        );
        let wire = record_to_bytes(&record);
        assert_eq!(
            genesis_attestation_binding(None, false, [2; 16], &wire),
            Ok(())
        );
        assert_eq!(
            genesis_attestation_binding(None, true, [2; 16], &wire),
            Err("engram_enable_attestation_required")
        );
        let attestation = || Attestation {
            sub: super::hex(&[2; 16]),
            wrapper_locator: [7; 32],
            wrapper_ct_hash: [8; 32],
            genesis_hash: record_hash(&record),
        };
        assert_eq!(
            genesis_attestation_binding(Some(&attestation()), true, [2; 16], &wire),
            Ok(())
        );
        let mut bad = attestation();
        bad.sub = super::hex(&[9; 16]);
        assert_eq!(
            genesis_attestation_binding(Some(&bad), true, [2; 16], &wire),
            Err("engram_enable_attestation_binding_mismatch")
        );
        let mut bad = attestation();
        bad.genesis_hash = [9; 32];
        assert_eq!(
            genesis_attestation_binding(Some(&bad), true, [2; 16], &wire),
            Err("engram_enable_attestation_binding_mismatch")
        );
        let mut bad = attestation();
        bad.wrapper_locator = [9; 32];
        assert_eq!(
            genesis_attestation_binding(Some(&bad), true, [2; 16], &wire),
            Err("engram_enable_attestation_binding_mismatch")
        );
        assert_eq!(
            genesis_attestation_binding(Some(&bad), false, [2; 16], &wire),
            Err("engram_enable_attestation_binding_mismatch")
        );
    }
}
/// Returns the rows that account creation (the `genesis_create` lifecycle
/// operation) writes for a one-device account. Tests of other routes use it to
/// create, purge and re-create the same account id through the production
/// account-creation code.
#[cfg(test)]
pub(super) fn genesis_effects_for_test(
    rows: &impl AccountRows,
    account_id: [u8; 16],
    device: [u8; 16],
) -> Vec<Effect> {
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &key,
        engram_core::control::RecordBody::Genesis {
            account_id,
            keyset_id: [4; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: key.verifying_key().to_bytes(),
            bmk_commitment: [6; 32],
            wrapper_locator: [1; 32],
            ts: 1,
        },
    );
    lifecycle_effects(
        rows,
        account_id,
        LifecycleRequest::GenesisCreate {
            account_generation: 1,
            quota_bytes: 1_000_000,
            device,
            control_head: engram_core::control::record_hash(&record),
            control_record: engram_core::control::record_to_bytes(&record),
        },
    )
    .unwrap()
}

#[cfg(test)]
mod bootstrap_usage_tests {
    use super::*;
    use rows_sql::MemRows;

    #[test]
    fn identical_genesis_after_purge_mints_a_new_account_incarnation() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &key,
            engram_core::control::RecordBody::Genesis {
                account_id: [3; 16],
                keyset_id: [4; 16],
                device_pseudonym: [5; 16],
                recovery_authority_pubkey: key.verifying_key().to_bytes(),
                bmk_commitment: [6; 32],
                wrapper_locator: [1; 32],
                ts: 1,
            },
        );
        let mut previous = None;
        for _ in 0..2 {
            let mut rows = MemRows::new();
            let effects = lifecycle_effects(
                &rows,
                [3; 16],
                LifecycleRequest::GenesisCreate {
                    account_generation: 1,
                    quota_bytes: 1000,
                    device: [5; 16],
                    control_head: engram_core::control::record_hash(&record),
                    control_record: engram_core::control::record_to_bytes(&record),
                },
            )
            .unwrap();
            rows.apply(&effects).unwrap();
            let incarnation = rows.registers().unwrap().account_incarnation;
            assert_ne!(incarnation, [0; 16]);
            assert_ne!(
                previous,
                Some(incarnation),
                "every enrollment must mint a new incarnation"
            );
            previous = Some(incarnation);
        }
    }

    #[test]
    fn genesis_preserves_starting_usage_when_adding_bootstrap_wrappers() {
        let mut rows = MemRows::new();
        let mut registers = rows.registers().unwrap();
        registers.used_bytes = 7;
        rows.apply(&[
            Effect::UpdateRegisters(registers),
            Effect::UpsertWrapper(super::rows_sql::WrapperRow {
                locator: [1; 32],
                wire_b3: [2; 32],
                wire_len: 96,
            }),
        ])
        .unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &key,
            engram_core::control::RecordBody::Genesis {
                account_id: [3; 16],
                keyset_id: [4; 16],
                device_pseudonym: [5; 16],
                recovery_authority_pubkey: key.verifying_key().to_bytes(),
                bmk_commitment: [6; 32],
                wrapper_locator: [1; 32],
                ts: 1,
            },
        );
        let effects = lifecycle_effects(
            &rows,
            [3; 16],
            LifecycleRequest::GenesisCreate {
                account_generation: 1,
                quota_bytes: 1000,
                device: [5; 16],
                control_head: engram_core::control::record_hash(&record),
                control_record: engram_core::control::record_to_bytes(&record),
            },
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.registers().unwrap().used_bytes, 103);
        assert_eq!(rows.registers().unwrap().wrapper_bytes, 96);
    }
}
