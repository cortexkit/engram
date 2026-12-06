use super::*;
use crate::typed_error;
use engram_core::cloud::gateway::{mint_device_auth, verify_device_auth_fences, GatewayError};
use engram_core::signed_req::{req_from_bytes, verify_req_signature, Operation};
use rows_sql::{AccountRows, RowsError};
use worker::{Method, Request, Response, Result};

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    if req.method() != Method::Post || !req.path().ends_with("/auth") {
        return None;
    }
    let body = match req.bytes().await {
        Ok(body) => body,
        Err(error) => return Some(Err(error)),
    };
    let path = req.path();
    let account = path
        .trim_matches('/')
        .split('/')
        .nth(1)
        .and_then(hex_to_array::<16>);
    let Some(account) = account else {
        return Some(typed_error(400, "malformed_account_identity"));
    };
    let result = prepare_auth(rows, account_do, account, &body);
    let (token, nonce, now) = match result {
        Ok(result) => result,
        Err(RowsError::Conflict(code)) if code == "device_not_enrolled" => {
            return Some(typed_error(403, &code));
        }
        Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => {
            return Some(typed_error(409, &code));
        }
        Err(error) => return Some(crate::internal_error("auth", &error)),
    };
    Some(
        match record_nonce_during_wipe(rows, account_do, nonce, now).await {
            Ok(()) => Response::from_json(&serde_json::json!({"token": token})),
            Err(error) => crate::internal_error("auth", &error),
        },
    )
}

fn prepare_auth<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    account: [u8; 16],
    wire: &[u8],
) -> std::result::Result<(String, [u8; 24], u64), RowsError> {
    let length: [u8; 4] = wire
        .get(..4)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| RowsError::InvalidInput("malformed_device_auth".into()))?;
    let signed_end = 4usize
        .checked_add(u32::from_le_bytes(length) as usize)
        .filter(|end| *end <= wire.len())
        .ok_or_else(|| RowsError::InvalidInput("malformed_device_auth".into()))?;
    let signed = req_from_bytes(&wire[4..signed_end])
        .ok_or_else(|| RowsError::InvalidInput("malformed_device_auth".into()))?;
    if signed.operation != Operation::DeviceAuth || signed.resource_id != [0; 32] {
        return Err(RowsError::Conflict("device_auth_operation_mismatch".into()));
    }
    if signed.account_id != account || signed.control_head != rows.control_head()? {
        return Err(RowsError::Conflict("device_auth_account_mismatch".into()));
    }
    let registers = rows.registers()?;
    let generation = u32::try_from(registers.account_generation)
        .map_err(|_| RowsError::InvalidInput("account_generation_overflow".into()))?;
    let now = rows.request_time();
    verify_device_auth_fences(
        &signed,
        now,
        generation,
        rows.nonce_seen(&signed.nonce)?,
        registers.purging,
        rows.session_reseed_unacked()?,
    )
    .map_err(|error| RowsError::Conflict(format!("device_auth_fence:{error:?}")))?;
    // Check the signature against the key the request names before looking
    // that key up, so a request forged without the private key gets the
    // bad-signature refusal whether or not the key is enrolled, and naming a
    // public key reveals nothing. A correctly signed request from a key the
    // roster does not list still gets `device_not_enrolled` below.
    // `mint_device_auth` repeats the check with the roster, head and
    // generation.
    verify_req_signature(&signed, &wire[signed_end..]).map_err(|error| {
        RowsError::Conflict(format!(
            "device_auth_refused:{:?}",
            GatewayError::Req(error)
        ))
    })?;
    // The token names the pseudonym the chain bound to this key, so a
    // recovered or rekeyed device mints under its own roster identity.
    let Some(pseudonym) = rows.resolve_bound_device(&signed.signer_pubkey)? else {
        return Err(RowsError::Conflict("device_not_enrolled".into()));
    };
    let mut roster = engram_core::control::RosterState {
        account_id: signed.account_id,
        head: rows.control_head()?,
        key_epoch: generation,
        ..Default::default()
    };
    roster.devices.insert(signed.signer_pubkey, pseudonym);
    let seed = crate::auth::worker_token_seed(&account_do.env);
    let mint = mint_device_auth(&signed, &wire[signed_end..], &roster, generation, now, seed)
        .map_err(|error| RowsError::Conflict(format!("device_auth_refused:{error:?}")))?;
    Ok((mint.token, signed.nonce, now))
}
