//! Account lifecycle: `POST /a/:id/lifecycle`.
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
//! `signed_act` is also admitted under a device worker token, so an enrolled
//! machine never needs a human login for these acts: the device signature is
//! the authority, and the account JWT added nothing a stolen login could not
//! supply. Under a worker token the record must be signed by the token's own
//! device, so one device's token cannot carry another key's record.
//! The standalone enable attestation grants only `genesis_create`. An enrolled
//! device raises the quota with the signed `QuotaRaise` act instead.
//!
//! A signed act is verified, applied and appended in ONE storage transaction:
//! the record's parent must be the current head and its seq the next one, the
//! chain fold checks the signer, the effect is derived from the decoded record
//! (the request carries no other arguments), and the record becomes the new
//! head. A record can be applied once: after it lands, its parent is no longer
//! the head. An exact replay of DeleteGenerations or QuotaRaise acknowledges
//! that commit without reapplying its effects.

use super::*;
use crate::account_limits::{self, limit_allowed, QUOTA_ABOVE_ACCOUNT_LIMIT};
use crate::typed_error;
use engram_core::control::{ChainError, LifecycleAct, RecordBody, RosterState};
use rows_sql::{AccountRows, Effect, RowsError};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[path = "lifecycle_routes/enable_genesis.rs"]
mod enable_genesis;

/// The retention policy an account starts with: a backup stays while it is
/// among its computer's 7 newest or younger than 7 days. An account without a
/// policy keeps every backup until its storage limit refuses new ones. Setting
/// a policy takes a signed act, so a person who never does that needs this one.
const NEW_ACCOUNT_KEEP_GENERATIONS: u64 = 7;
const NEW_ACCOUNT_KEEP_DAYS: u32 = 7;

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

/// Operations that used to run on the account JWT alone and now need a signed
/// record. Named so a caller still sending them gets a refusal that says what
/// is missing rather than a parse error.
const RECORD_REQUIRED_OPERATIONS: &[&str] = &[
    "purge_request",
    "retention_policy_set",
    "release_entry_floor",
    "release_entry_floors",
    "delete_generations",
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
/// The refusal code for a record sent under a worker token whose device is
/// not the record's signer.
pub(crate) const SIGNER_NOT_TOKEN_DEVICE: &str = "lifecycle_signer_not_token_device";

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/lifecycle") {
        return None;
    }
    // The edge sets this header only from a verified worker token, so its
    // presence means the caller is that device, not an account login.
    let token_device = match req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
    {
        None => None,
        Some(value) => match hex_to_array::<16>(&value) {
            Some(device) => Some(device),
            None => return Some(typed_error(400, "bad_device_pseudonym")),
        },
    };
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
    let request = match serde_json::from_value::<LifecycleRequest>(body) {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_lifecycle_request")),
    };
    if token_device.is_some() && !matches!(&request, LifecycleRequest::SignedAct { .. }) {
        return Some(typed_error(403, "account_jwt_required"));
    }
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
    let account_limit = account_limits::account_limit(&account_do.env, account_id);
    let enable_deadline = match crate::auth::enable_deadline(req) {
        Ok(deadline) => deadline,
        Err(error) => return Some(Err(error)),
    };
    if enable_deadline.is_some() && !matches!(&request, LifecycleRequest::GenesisCreate { .. }) {
        return Some(typed_error(403, crate::auth::ENABLE_FORBIDDEN));
    }
    if let LifecycleRequest::SignedAct { record } = request {
        let body = engram_core::control::record_from_bytes(&record).map(|record| record.body);
        let is_delete = matches!(
            body,
            Some(RecordBody::Lifecycle(
                LifecycleAct::DeleteGenerations { .. }
            ))
        );
        let requested_raise = match &body {
            Some(RecordBody::Lifecycle(LifecycleAct::QuotaRaise { quota_bytes })) => {
                Some(*quota_bytes)
            }
            _ => None,
        };
        // Deletions require already-bound keys; a refused raise must not
        // backfill bindings on an older account.
        if let Some(device) = token_device.filter(|_| !is_delete && requested_raise.is_none()) {
            if let Err(error) = signer_is_token_device(rows, &record, device, true, None) {
                return Some(refusal(error));
            }
        }
        let backup_wipe = matches!(body, Some(RecordBody::Lifecycle(LifecycleAct::BackupWipe)));
        let purge_request = matches!(
            body,
            Some(RecordBody::Lifecycle(LifecycleAct::PurgeRequest))
        );
        if backup_wipe {
            if let Err(error) = crate::v3::wipe::arm(account_do).await {
                return Some(Err(error));
            }
        }
        let purge_signed_before = account_do.purge_signed.get();
        if purge_request {
            // Arm before the commit, so that a restart right after it can't
            // leave a purge that nobody continues. A refused act costs one
            // extra wake at most.
            account_do.purge_signed.set(true);
            if let Err(error) = account_do.arm_purge_retry().await {
                account_do.purge_signed.set(purge_signed_before);
                return Some(Err(error));
            }
        }
        // Verify, derive, apply and append inside one transaction, so the
        // head the record was checked against is the head it moves.
        let cache = std::rc::Rc::clone(&account_do.verified_fold);
        let applied = account_do
            .in_row_transaction(rows, move |write_rows| {
                // Re-check inside the transaction: the key binding only changes
                // with a control append, which this transaction would also see.
                if let Some(device) = token_device {
                    signer_is_token_device(
                        write_rows,
                        &record,
                        device,
                        false,
                        requested_raise.map(|_| &*cache),
                    )?;
                }
                let plan = match signed_act_effects_cached(
                    &*write_rows,
                    &record,
                    Some(&cache),
                    account_limit,
                ) {
                    Err(RowsError::Conflict(code)) if code == QUOTA_BELOW_USED_BYTES => {
                        if let Some(RecordBody::Lifecycle(LifecycleAct::QuotaLower {
                            quota_bytes,
                        })) = body
                        {
                            // Read the same registers in the same transaction
                            // that refused the signed lower, before any mutation.
                            return Ok(Err(serde_json::json!({
                                "code": QUOTA_BELOW_USED_BYTES,
                                "detail": {
                                    "usedBytes": write_rows.registers()?.used_bytes,
                                    "quotaBytes": quota_bytes,
                                },
                            })));
                        }
                        return Err(RowsError::Conflict(code));
                    }
                    other => other?,
                };
                if let Some(deletion) = plan.deletion {
                    if let Some(refusal) = deletion.apply(write_rows)? {
                        let refusal = serde_json::to_value(refusal)
                            .map_err(|error| RowsError::Storage(error.to_string()))?;
                        return Ok(Err(refusal));
                    }
                }
                if !plan.effects.is_empty() {
                    write_rows.apply(&plan.effects)?;
                }
                if backup_wipe {
                    crate::v3::wipe::begin_backup_wipe(write_rows)?;
                }
                if purge_request {
                    super::super::purge_lifecycle::preserve_receipt_deadline(write_rows)?;
                }
                Ok(Ok(plan.head))
            })
            .await;
        if purge_request && !matches!(applied, Ok(Ok(_))) {
            account_do.purge_signed.set(purge_signed_before);
        }
        return Some(match applied {
            Ok(Ok(new_head)) => Response::from_json(&serde_json::json!({
                "applied": true,
                "control_head": hex(&new_head),
            })),
            Ok(Err(refusal)) => Response::from_json(&refusal).map(|r| r.with_status(409)),
            Err(error) => quota_refusal(error, account_limit, requested_raise),
        });
    }
    if let LifecycleRequest::GenesisCreate { control_record, .. } = &request {
        if let Err(code) = genesis_attestation_binding(
            attestation.as_ref(),
            enable_deadline.is_some() || crate::auth::attestation_enforced(&account_do.env),
            account_id,
            control_record,
        ) {
            return Some(typed_error(403, code));
        }
        if let Some(deadline) = enable_deadline {
            let Some(attestation) = attestation else {
                return Some(typed_error(401, "engram_enable_attestation_required"));
            };
            return Some(
                enable_genesis::apply(
                    rows,
                    account_do,
                    account_id,
                    request,
                    attestation,
                    deadline,
                    account_limit,
                )
                .await,
            );
        }
        if let Some(response) = genesis_credit_denial(&account_do.env, account_id).await {
            return Some(response);
        }
    }
    if let LifecycleRequest::QuotaSet { quota_bytes } = request {
        let applied = apply_quota(rows, account_do, account_id, request, account_limit).await;
        return Some(match applied {
            Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
            Err(error) => quota_refusal(error, account_limit, Some(quota_bytes)),
        });
    }
    let LifecycleRequest::GenesisCreate {
        control_record,
        quota_bytes,
        ..
    } = &request
    else {
        unreachable!("handled the other lifecycle requests");
    };
    let bindings = genesis_bindings(control_record);
    let quota_bytes = *quota_bytes;
    let effects = match lifecycle_effects(rows, account_id, request, account_limit) {
        Ok(effects) => effects,
        Err(error) => return Some(quota_refusal(error, account_limit, Some(quota_bytes))),
    };
    Some(
        match apply_genesis(rows, account_do, effects, bindings).await {
            Ok(()) => Response::from_json(&serde_json::json!({"applied": true})),
            Err(RowsError::Conflict(code)) => typed_error(409, &code),
            Err(error) => crate::internal_error("lifecycle", &error),
        },
    )
}

async fn genesis_credit_denial(
    env: &worker::Env,
    account_id: [u8; 16],
) -> Option<Result<Response>> {
    if !crate::credit::enabled(env) {
        return None;
    }
    let account = crate::metering::account_ulid(account_id);
    match crate::credit::read(env, &account).await {
        Ok(credit) if credit.exhausted() => Some(credit.refusal()),
        Ok(_) => None,
        Err(crate::credit::ReadError::AccountDeleted) => Some(typed_error(403, "account_deleted")),
        Err(crate::credit::ReadError::Unavailable) => Some(typed_error(503, "unavailable")),
    }
}

/// Apply an unsigned `quota_set`. It writes the whole row of registers back, so
/// the row has to be read in the same transaction. Otherwise a purge or a new
/// retention policy that commits in between would be undone.
async fn apply_quota<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    account_id: [u8; 16],
    request: LifecycleRequest,
    account_limit: u64,
) -> rows_sql::R<()> {
    if crate::test_hooks_enabled(&account_do.env) {
        account_do
            .test_quota_commit_pause
            .wait()
            .await
            .map_err(|error| RowsError::Storage(error.to_string()))?;
    }
    account_do
        .in_ownership_transaction(rows, move |write_rows| {
            let effects = lifecycle_effects(write_rows, account_id, request, account_limit)?;
            write_rows.apply(&effects)
        })
        .await
}

/// Set readiness when a new account is initialized, separately from ordinary
/// register updates so a stale legacy register value can never clear it.
async fn apply_genesis<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
    bindings: Vec<rows_sql::RosterKeyBinding>,
) -> std::result::Result<(), RowsError> {
    if crate::test_hooks_enabled(&account_do.env) {
        account_do
            .test_legacy_genesis_commit_pause
            .wait()
            .await
            .map_err(|error| RowsError::Storage(error.to_string()))?;
    }
    account_do
        .in_ownership_transaction(rows, move |write_rows| {
            // The legacy request prepared its effects before entering this
            // transaction. Another genesis may have committed in between.
            if write_rows.account_exists()? {
                return Err(RowsError::Conflict("genesis_exists".into()));
            }
            commit_genesis(write_rows, &effects, &bindings)
        })
        .await?;
    // Genesis installed the same store tables. Share that knowledge only
    // after its ownership transaction commits.
    rows.confirm_v3_store_schema_ready();
    Ok(())
}

fn commit_genesis<B: rows_sql::SqlBackend>(
    rows: &mut rows_sql::SqlRows<B>,
    effects: &[Effect],
    bindings: &[rows_sql::RosterKeyBinding],
) -> rows_sql::R<()> {
    rows.apply(effects)?;
    rows.replace_roster_bindings(bindings)?;
    crate::v3::store::prepare_genesis_claim_schema(rows)?;
    rows.counting()
        .exec_direct("UPDATE v2_registers SET v3_ready=1 WHERE id=1", &[])
        .map_err(RowsError::Storage)?;
    Ok(())
}

/// Render a refusal as `{"code": ...}`: 403 when the credential or signer is
/// not enough, 400 for invalid input, 404 for missing rows, 409 for conflicts,
/// and 500 for storage failures.
fn refusal(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code) => {
            let status = if code == RECORD_REQUIRED
                || code == SIGNER_UNAUTHORIZED
                || code == SIGNER_NOT_TOKEN_DEVICE
            {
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

fn quota_refusal(error: RowsError, account_limit: u64, requested: Option<u64>) -> Result<Response> {
    if let Some(requested) = requested {
        if matches!(&error, RowsError::Conflict(code) if code == QUOTA_ABOVE_ACCOUNT_LIMIT) {
            return Response::from_json(&account_limits::refusal_detail(account_limit, requested))
                .map(|response| response.with_status(409));
        }
    }
    refusal(error)
}

/// Under a worker token, the record's signer key must be the key the chain
/// binds to the token's device. `backfill` lets the first check rebuild key
/// bindings for an account created before they were stored; the check inside
/// the write transaction only reads. A malformed record passes here and is
/// refused by the verifier with its own code.
fn signer_is_token_device<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    wire: &[u8],
    device: [u8; 16],
    backfill: bool,
    read_legacy_binding: Option<&VerifiedFoldCache>,
) -> std::result::Result<(), RowsError> {
    let Some(record) = engram_core::control::record_from_bytes(wire) else {
        return Ok(());
    };
    let bound = if backfill {
        rows.resolve_bound_device(&record.signer_pubkey)?
    } else {
        rows.bound_device(&record.signer_pubkey)?
    };
    let bound = match (bound, read_legacy_binding) {
        (None, Some(cache)) => verified_fold(rows, Some(cache))?
            .state()
            .devices
            .get(&record.signer_pubkey)
            .copied(),
        (bound, _) => bound,
    };
    if bound == Some(device) {
        Ok(())
    } else {
        Err(RowsError::Conflict(SIGNER_NOT_TOKEN_DEVICE.into()))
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

fn check_genesis_quota(quota_bytes: u64, account_limit: u64) -> rows_sql::R<()> {
    if limit_allowed(0, rows_sql::effective_quota(quota_bytes), account_limit) {
        Ok(())
    } else {
        Err(RowsError::Conflict(QUOTA_ABOVE_ACCOUNT_LIMIT.into()))
    }
}

fn lifecycle_effects(
    rows: &impl AccountRows,
    account_id: [u8; 16],
    request: LifecycleRequest,
    account_limit: u64,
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
            registers.retention_keep_generations = NEW_ACCOUNT_KEEP_GENERATIONS;
            registers.retention_keep_days = Some(NEW_ACCOUNT_KEEP_DAYS);
            // Bootstrap uploads precede quota enrollment; charge those accepted
            // bytes now, without discarding any starting usage in the registers.
            // `quota_bytes` is the account's fixed storage safety ceiling, not
            // a plan allowance; see `rows_sql::STORAGE_CEILING_EXCEEDED`. A
            // stored 0 means the default ceiling, exactly as publish
            // reservations read it; the stored value itself stays 0.
            check_genesis_quota(quota_bytes, account_limit)?;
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
            if !limit_allowed(
                rows_sql::effective_quota(registers.quota_bytes),
                rows_sql::effective_quota(quota_bytes),
                account_limit,
            ) {
                return Err(RowsError::Conflict(QUOTA_ABOVE_ACCOUNT_LIMIT.into()));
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
/// except for exact replays of a committed DeleteGenerations or QuotaRaise),
/// `control_sequence_conflict`, `control_chain_full`, `lifecycle_signer_unauthorized`,
/// `control_record_invalid`, and the per-act refusals in `act_effects`.
#[cfg(test)]
fn signed_act_effects(
    rows: &impl AccountRows,
    wire: &[u8],
) -> std::result::Result<(Vec<Effect>, [u8; 32]), RowsError> {
    let plan = signed_act_effects_cached(rows, wire, None, account_limits::ACCOUNT_LIMIT_BYTES)?;
    Ok((plan.effects, plan.head))
}

struct SignedActPlan {
    effects: Vec<Effect>,
    head: [u8; 32],
    deletion: Option<crate::v3::retention::DeleteGenerations>,
}

fn signed_act_effects_cached(
    rows: &impl AccountRows,
    wire: &[u8],
    cache: Option<&VerifiedFoldCache>,
    account_limit: u64,
) -> rows_sql::R<SignedActPlan> {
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
        // Compare the stored wire, not just the current head: other valid
        // appends may have landed while the sender was retrying a lost reply.
        if matches!(
            act,
            LifecycleAct::DeleteGenerations { .. } | LifecycleAct::QuotaRaise { .. }
        ) && rows
            .chain_page(record.seq, None)?
            .rows
            .first()
            .is_some_and(|row| row.seq == record.seq && row.wire == wire)
        {
            return Ok(SignedActPlan {
                effects: Vec::new(),
                head: engram_core::control::record_hash(&record),
                deletion: None,
            });
        }
        return Err(RowsError::Conflict("control_head_mismatch".into()));
    }
    let mut fold = verified_fold(rows, cache)?;
    if record.seq != fold.state().head_seq + 1 {
        return Err(RowsError::Conflict("control_sequence_conflict".into()));
    }
    if !fold.has_room_for(&record) {
        return Err(RowsError::Conflict(CONTROL_CHAIN_FULL.into()));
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
    let (mut effects, deletion) = match record.body {
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations { device, ranks }) => (
            Vec::new(),
            Some(crate::v3::retention::DeleteGenerations { device, ranks }),
        ),
        _ => (
            act_effects(rows, act, &roster, &record.signer_pubkey, account_limit)?,
            None,
        ),
    };
    if let Some(cache) = cache {
        cache.remember(rows.registers()?.account_generation, fold);
    }
    effects.push(Effect::SetControlHead(new_head));
    effects.push(Effect::InsertChain(rows_sql::ChainRow {
        seq: record.seq,
        wire: wire.to_vec(),
    }));
    Ok(SignedActPlan {
        effects,
        head: new_head,
        deletion,
    })
}

const QUOTA_BELOW_USED_BYTES: &str = "quota_below_used_bytes";

/// The state change one verified act makes, derived only from its fields.
/// `roster` is the chain's roster before the act; `signer` has already been
/// authorised by the chain fold.
fn act_effects(
    rows: &impl AccountRows,
    act: &LifecycleAct,
    roster: &RosterState,
    signer: &[u8; 32],
    account_limit: u64,
) -> std::result::Result<Vec<Effect>, RowsError> {
    let mut registers = rows.registers()?;
    let current_generation = registers.account_generation;
    let refuse = |code: &str| Err(RowsError::Conflict(code.into()));
    let integers: Vec<u64> = match act {
        LifecycleAct::BackupWipe => Vec::new(),
        LifecycleAct::QuotaLower { quota_bytes } | LifecycleAct::QuotaRaise { quota_bytes } => {
            vec![*quota_bytes]
        }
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
        LifecycleAct::ReclaimUnknown { .. } => Err(RowsError::InvalidInput(
            "lifecycle_act_not_supported".into(),
        )),
        LifecycleAct::DeleteGenerations { .. } => {
            unreachable!("planned separately from row effects")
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
                return refuse(QUOTA_BELOW_USED_BYTES);
            }
            registers.quota_bytes = *quota_bytes;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
        LifecycleAct::QuotaRaise { quota_bytes } => {
            // The same rule as the account-JWT `quota_set`: equal is a no-op
            // raise, and lowering needs `QuotaLower`.
            if *quota_bytes < registers.quota_bytes {
                return refuse("quota_raise_must_not_lower");
            }
            if !limit_allowed(
                rows_sql::effective_quota(registers.quota_bytes),
                rows_sql::effective_quota(*quota_bytes),
                account_limit,
            ) {
                return refuse(QUOTA_ABOVE_ACCOUNT_LIMIT);
            }
            registers.quota_bytes = *quota_bytes;
            Ok(vec![Effect::UpdateRegisters(registers)])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{AccountRows, Effect, MemRows, RowsError};
    use super::{genesis_bindings, lifecycle_effects, signed_act_effects, LifecycleRequest};
    use crate::account_limits;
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
                account_limits::ACCOUNT_LIMIT_BYTES,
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
                account_limits::ACCOUNT_LIMIT_BYTES,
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
                account_limits::ACCOUNT_LIMIT_BYTES,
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

    #[test]
    fn signed_delete_generations_requires_a_roster_signer() {
        let fixture = Fixture::new(false);
        let chain = fixture.rows.chain_page(0, None).unwrap().rows;
        let head = fixture.rows.control_head().unwrap();
        let registers = fixture.rows.registers().unwrap();
        let act = LifecycleAct::DeleteGenerations {
            device: [1; 16],
            ranks: vec![(3, [2; 16])],
        };
        assert_eq!(
            crate::v3::lifecycle_route(&act),
            Some(crate::v3::routes::Route::DeleteGenerations)
        );
        let wire = fixture.sign(&fixture.recovery, act);

        assert_eq!(
            conflict(signed_act_effects(&fixture.rows, &wire)),
            super::SIGNER_UNAUTHORIZED
        );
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
                LifecycleRequest::QuotaSet { quota_bytes: 50 },
                account_limits::ACCOUNT_LIMIT_BYTES,
            ),
            Err(RowsError::Conflict(code)) if code == super::RECORD_REQUIRED
        ));
        let raised = lifecycle_effects(
            &fixture.rows,
            ACCOUNT,
            LifecycleRequest::QuotaSet { quota_bytes: 200 },
            account_limits::ACCOUNT_LIMIT_BYTES,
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

    /// A device raises the quota with a signed `QuotaRaise`, so it needs no
    /// account login; the act can keep the quota but never lower it.
    #[test]
    fn signed_quota_raise_raises_or_keeps_but_never_lowers() {
        let mut fixture = Fixture::new(false);
        let raise = fixture.sign(
            &fixture.device,
            LifecycleAct::QuotaRaise { quota_bytes: 300 },
        );
        fixture.land(&raise).unwrap();
        assert_eq!(fixture.rows.registers().unwrap().quota_bytes, 300);
        let keep = fixture.sign(
            &fixture.device,
            LifecycleAct::QuotaRaise { quota_bytes: 300 },
        );
        fixture.land(&keep).unwrap();
        let lower = fixture.sign(
            &fixture.device,
            LifecycleAct::QuotaRaise { quota_bytes: 299 },
        );
        assert_eq!(
            fixture.land(&lower),
            Err("quota_raise_must_not_lower".into())
        );
        assert_eq!(fixture.rows.registers().unwrap().quota_bytes, 300);
    }

    #[test]
    fn reseed_advances_to_u32_max_but_cannot_wrap() {
        let mut fixture = Fixture::new(false);
        let mut registers = fixture.rows.registers().unwrap();
        registers.account_generation = u64::from(u32::MAX) - 1;
        fixture
            .rows
            .apply(&[Effect::UpdateRegisters(registers)])
            .unwrap();
        let wire = fixture.sign(
            &fixture.device,
            LifecycleAct::Reseed {
                account_generation: u32::MAX,
            },
        );
        fixture.land(&wire).unwrap();
        assert_eq!(
            fixture.rows.registers().unwrap().account_generation,
            u64::from(u32::MAX)
        );
        for generation in [0, 1, u32::MAX] {
            let wire = fixture.sign(
                &fixture.device,
                LifecycleAct::Reseed {
                    account_generation: generation,
                },
            );
            assert_eq!(
                fixture.land(&wire),
                Err("account_generation_must_advance_by_one".into())
            );
            assert_eq!(
                fixture.rows.registers().unwrap().account_generation,
                u64::from(u32::MAX)
            );
        }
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

    /// A batched floor release applies every named floor.
    #[test]
    fn batched_floor_release() {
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
                    .floor_releases
                    .get(&(floor.device, floor.entry))
                    .map(|release| release.rank),
                Some(4)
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
            expires_at_unix_s: 301,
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
#[cfg(test)]
mod bootstrap_usage_tests {
    use super::*;
    use rows_sql::MemRows;

    #[test]
    fn first_chain_row_cannot_be_replaced() {
        use rows_sql::{ChainRow, CountingSql, InstanceGauge, RequestCounters, SqlRows};
        use std::sync::Arc;

        let mut rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("genesis".into()))),
        ));
        rows.prepare_unenrolled_schema().unwrap();
        let insert = |byte| {
            Effect::InsertChain(ChainRow {
                seq: 0,
                wire: vec![byte],
            })
        };
        rows.apply(&[insert(1)]).unwrap();
        assert!(rows.apply(&[insert(2)]).is_err());
        assert_eq!(rows.chain_page(0, None).unwrap().rows[0].wire, [1]);
    }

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
                account_limits::ACCOUNT_LIMIT_BYTES,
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
            account_limits::ACCOUNT_LIMIT_BYTES,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.registers().unwrap().used_bytes, 103);
        assert_eq!(rows.registers().unwrap().wrapper_bytes, 96);
    }

    /// Without a policy the retention pass never retires a backup, so an
    /// account nobody configures would fill up to its storage limit.
    #[test]
    fn a_new_account_keeps_seven_backups_and_seven_days() {
        let mut rows = MemRows::new();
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
            account_limits::ACCOUNT_LIMIT_BYTES,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        let registers = rows.registers().unwrap();
        assert_eq!(registers.retention_keep_generations, 7);
        assert_eq!(registers.retention_keep_days, Some(7));
    }
}
