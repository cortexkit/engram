//! Total-loss recovery append: `POST /a/:id/recovery`.
//!
//! A user who has lost every enrolled device recovers on a fresh machine. That
//! machine has no roster key, so it cannot mint a worker token or use the roster
//! CAS, which only admits callers already on the roster. This route accepts one
//! record type, RECOVERY_RESET, from a caller holding the account JWT. The edge
//! admits only account JWTs here and refuses worker tokens.
//!
//! Recovery needs both credentials. The account JWT proves a human controls the
//! account. The RECOVERY_RESET must be signed by the account's current recovery
//! authority, which only the recovery code can re-derive, and the chain fold
//! enforces that signer. Neither credential recovers the account alone: a JWT
//! holder without the code cannot sign the record, and a signed record without a
//! JWT never reaches this object.

use super::*;
use crate::typed_error;
use engram_core::control::{ChainError, RecordBody};
use rows_sql::{AccountRows, Effect, RowsError};
use serde::Deserialize;
use worker::{Method, Request, Response, Result};

#[derive(Debug, Deserialize)]
struct RecoveryRequest {
    record: Vec<u8>,
}

/// Why a recovery append was refused, carrying the typed code and status.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: u16,
    code: &'static str,
}

impl Refusal {
    const fn new(status: u16, code: &'static str) -> Self {
        Self { status, code }
    }
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/recovery") {
        return None;
    }
    // The edge forwards a device pseudonym only for worker tokens, which it
    // already refuses on this route. Refusing here too keeps the route
    // unreachable by a roster device even if that edge entry regresses.
    if req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .is_some()
    {
        return Some(typed_error(403, "account_jwt_required"));
    }
    let request = match req.json::<RecoveryRequest>().await {
        Ok(request) => request,
        Err(_) => return Some(typed_error(400, "malformed_recovery_request")),
    };
    let cache = std::rc::Rc::clone(&account_do.verified_fold);
    Some(
        match account_do
            .in_ownership_transaction(rows, move |write_rows| {
                // Check the head and capacity in the transaction that moves
                // the head; another device may have taken the last slot.
                let (effects, bindings) =
                    match recovery_effects_cached(&*write_rows, request.record, Some(&cache)) {
                        Ok(result) => result,
                        Err(Ok(refusal)) => return Ok(Err(refusal)),
                        Err(Err(error)) => return Err(error),
                    };
                write_rows.apply(&effects)?;
                write_rows.replace_roster_bindings(&bindings)?;
                Ok(Ok(()))
            })
            .await
        {
            Ok(Ok(())) => Response::from_json(&serde_json::json!({"applied": true})),
            Ok(Err(refusal)) => typed_error(refusal.status, refusal.code),
            Err(error) => crate::internal_error("recovery", &error),
        },
    )
}

/// Verify a RECOVERY_RESET against the stored chain and return the effects that
/// append it: the new head, the chain row, the roster with the recovered
/// device, and the key bindings of the extended chain.
///
/// The outer error is a typed refusal; the inner is a storage failure.
#[allow(clippy::type_complexity)]
#[cfg(test)]
fn recovery_effects(
    rows: &impl AccountRows,
    record: Vec<u8>,
) -> std::result::Result<
    (Vec<Effect>, Vec<rows_sql::RosterKeyBinding>),
    std::result::Result<Refusal, RowsError>,
> {
    recovery_effects_cached(rows, record, None)
}

#[allow(clippy::type_complexity)]
fn recovery_effects_cached(
    rows: &impl AccountRows,
    record: Vec<u8>,
    cache: Option<&VerifiedFoldCache>,
) -> std::result::Result<
    (Vec<Effect>, Vec<rows_sql::RosterKeyBinding>),
    std::result::Result<Refusal, RowsError>,
> {
    let candidate = engram_core::control::record_from_bytes(&record)
        .ok_or(Ok(Refusal::new(400, "control_record_malformed")))?;
    crate::bounded_sql_integer(candidate.seq).map_err(|code| Ok(Refusal::new(400, code)))?;
    // Only a reset may arrive under a bare account JWT. Any other record type
    // is signed by a roster device, and a roster device has the roster route.
    if !matches!(candidate.body, RecordBody::RecoveryReset { .. }) {
        return Err(Ok(Refusal::new(403, "recovery_reset_required")));
    }
    if rows.control_head().map_err(Err)? != candidate.parent {
        return Err(Ok(Refusal::new(409, "control_head_mismatch")));
    }
    let mut fold = verified_fold(rows, cache).map_err(Err)?;
    if candidate.seq != fold.state().head_seq + 1 {
        return Err(Ok(Refusal::new(409, "control_sequence_conflict")));
    }
    if !fold.has_room_for(&candidate) {
        return Err(Ok(Refusal::new(409, CONTROL_CHAIN_FULL)));
    }
    let new_head = engram_core::control::record_hash(&candidate);
    // The fold is the signer check: a RECOVERY_RESET verifies only when the
    // account's current recovery authority signed it.
    fold.push_new(&candidate).map_err(|error| {
        Ok(match error {
            ChainError::UnauthorizedSigner { .. } | ChainError::BadSignature { .. } => {
                Refusal::new(403, "recovery_reset_unauthorized")
            }
            _ => Refusal::new(400, "control_record_invalid"),
        })
    })?;
    let projection = fold.state().clone();
    if let Some(cache) = cache {
        cache.remember(rows.registers().map_err(Err)?.account_generation, fold);
    }
    let mut devices: Vec<[u8; 16]> = projection.devices.values().copied().collect();
    devices.sort_unstable();
    Ok((
        vec![
            Effect::SetControlHead(new_head),
            Effect::InsertChain(rows_sql::ChainRow {
                seq: projection.head_seq,
                wire: record,
            }),
            Effect::UpdateRoster(rows_sql::RosterState { devices }),
        ],
        rows_sql::chain_bindings(&projection),
    ))
}

#[cfg(test)]
mod tests {
    use super::rows_sql::{AccountRows, Effect, MemRows, RosterState};
    use super::{recovery_effects, Refusal};
    use ed25519_dalek::SigningKey;
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};

    struct Account {
        rows: MemRows,
        device: SigningKey,
        recovery: SigningKey,
        head: [u8; 32],
    }

    fn account() -> Account {
        let device = SigningKey::from_bytes(&[0x11; 32]);
        let recovery = SigningKey::from_bytes(&[0x22; 32]);
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [2; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                bmk_commitment: [0x44; 32],
                wrapper_locator: [0x55; 32],
                ts: 1,
            },
        );
        let head = record_hash(&genesis);
        let mut rows = MemRows::new();
        rows.apply(&[
            Effect::SetControlHead(head),
            Effect::InsertChain(super::rows_sql::ChainRow {
                seq: 0,
                wire: record_to_bytes(&genesis),
            }),
            Effect::UpdateRoster(RosterState {
                devices: vec![[2; 16]],
            }),
        ])
        .unwrap();
        Account {
            rows,
            device,
            recovery,
            head,
        }
    }

    fn reset(account: &Account, parent: [u8; 32], seq: u64, signer: &SigningKey) -> Vec<u8> {
        record_to_bytes(&sign_record(
            parent,
            seq,
            signer,
            RecordBody::RecoveryReset {
                new_device_pubkey: [0x66; 32],
                device_pseudonym: [7; 16],
                recovery_authority_pubkey: account.recovery.verifying_key().to_bytes(),
                wrapper_epoch: 0,
                ts: 2,
            },
        ))
    }

    fn refusal(result: Result<impl Sized, Result<Refusal, impl Sized>>) -> Refusal {
        match result {
            Err(Ok(refusal)) => refusal,
            Err(Err(_)) => panic!("storage failure instead of a refusal"),
            Ok(_) => panic!("the recovery append was accepted"),
        }
    }

    #[test]
    fn a_reset_signed_by_the_recovery_authority_lands_and_binds_its_key() {
        let mut account = account();
        let wire = reset(&account, account.head, 1, &account.recovery);
        let (effects, bindings) = recovery_effects(&account.rows, wire.clone()).unwrap();
        account.rows.apply(&effects).unwrap();
        assert_eq!(account.rows.chain_page(1, None).unwrap().rows[0].wire, wire);
        assert_eq!(
            account.rows.roster().unwrap().devices,
            vec![[2; 16], [7; 16]]
        );
        assert!(bindings
            .iter()
            .any(|binding| binding.pubkey == [0x66; 32] && binding.device == [7; 16]));
    }

    #[test]
    fn a_reset_signed_by_any_other_key_is_refused() {
        let account = account();
        let wire = reset(&account, account.head, 1, &account.device);
        assert_eq!(
            refusal(recovery_effects(&account.rows, wire)),
            Refusal::new(403, "recovery_reset_unauthorized")
        );
    }

    #[test]
    fn only_a_recovery_reset_is_accepted_on_this_path() {
        let account = account();
        // Valid for the fold: the enrolled device may add a device.
        let add = record_to_bytes(&sign_record(
            account.head,
            1,
            &account.device,
            RecordBody::RosterAdd {
                new_pubkey: [0x77; 32],
                device_pseudonym: [8; 16],
                ts: 2,
            },
        ));
        assert_eq!(
            refusal(recovery_effects(&account.rows, add)),
            Refusal::new(403, "recovery_reset_required")
        );
    }

    #[test]
    fn a_reset_that_does_not_extend_the_current_head_is_refused() {
        let account = account();
        let stale = reset(&account, [9; 32], 1, &account.recovery);
        assert_eq!(
            refusal(recovery_effects(&account.rows, stale)),
            Refusal::new(409, "control_head_mismatch")
        );
        let skipped = reset(&account, account.head, 2, &account.recovery);
        assert_eq!(
            refusal(recovery_effects(&account.rows, skipped)),
            Refusal::new(409, "control_sequence_conflict")
        );
    }
}
