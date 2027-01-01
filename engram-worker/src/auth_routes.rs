use super::*;
use crate::typed_error;
use engram_core::cloud::gateway::{mint_device_auth, verify_device_auth_fences, GatewayError};
use engram_core::signed_req::{req_from_bytes, verify_req_signature, Operation};
use rows_sql::{AccountRows, RowsError};
use worker::{Method, Request, Response, Result};

#[path = "backup_account_admission.rs"]
mod backup_account_admission;
use backup_account_admission::MintedAuth;

/// A DeviceAuth resource ID is all zero for a legacy mint. A reporting mint
/// uses this 13-byte tag, a little-endian `u32` reader version, and 15 zero bytes.
/// The request signature binds the whole resource ID; the mint body is unchanged.
const CONTROL_READER_RESOURCE_TAG: &[u8; 13] = b"controlReader";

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
    let seed = crate::auth::worker_token_seed(&account_do.env);
    let result = account_do
        .in_wipe_admitted_transaction(rows, move |write_rows| {
            mint_and_record_auth(write_rows, account, &body, seed)
        })
        .await;
    Some(match result {
        Ok(Some(mint)) => {
            let header = req
                .headers()
                .get(crate::BACKUP_ACCOUNT_TOKEN_HEADER)
                .ok()
                .flatten();
            backup_account_admission::admit(account_do, rows, account, mint, header.as_deref())
                .await
        }
        Ok(None) => typed_error(403, "device_not_enrolled"),
        Err(RowsError::Conflict(code) | RowsError::InvalidInput(code)) => typed_error(409, &code),
        Err(error) => crate::internal_error("auth", &error),
    })
}

fn decode_resource_id(resource_id: &[u8; 32]) -> rows_sql::R<Option<u32>> {
    if *resource_id == [0; 32] {
        return Ok(None);
    }
    let report = resource_id
        .strip_prefix(CONTROL_READER_RESOURCE_TAG)
        .and_then(|tail| tail.split_first_chunk::<4>())
        .filter(|(_, padding)| *padding == [0; 15])
        .map(|(reader, _)| u32::from_le_bytes(*reader))
        .ok_or_else(|| RowsError::Conflict("device_auth_operation_mismatch".into()))?;
    Ok(Some(report))
}

/// Verify and write in the same transaction so a replay cannot replace the
/// latest report, even if it races a fresh mint.
fn mint_and_record_auth<B: rows_sql::SqlBackend>(
    rows: &mut rows_sql::SqlRows<B>,
    account: [u8; 16],
    wire: &[u8],
    seed: Option<[u8; 32]>,
) -> rows_sql::R<Option<MintedAuth>> {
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
    if signed.operation != Operation::DeviceAuth {
        return Err(RowsError::Conflict("device_auth_operation_mismatch".into()));
    }
    let reader = decode_resource_id(&signed.resource_id)?;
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
        // A missing key still refuses the mint, but the verified roster
        // backfill must commit even when it did not find this signer.
        return Ok(None);
    };
    let mut roster = engram_core::control::RosterState {
        account_id: signed.account_id,
        head: rows.control_head()?,
        key_epoch: generation,
        ..Default::default()
    };
    roster.devices.insert(signed.signer_pubkey, pseudonym);
    let mint = mint_device_auth(&signed, &wire[signed_end..], &roster, generation, now, seed)
        .map_err(|error| RowsError::Conflict(format!("device_auth_refused:{error:?}")))?;
    let saved_key = rows.backup_account_key(pseudonym)?;
    record_nonce(rows, signed.nonce, now)?;
    rows.store_control_reader(signed.signer_pubkey, reader)?;
    Ok(Some(MintedAuth {
        token: mint.token,
        device: pseudonym,
        signer: signed.signer_pubkey,
        generation,
        saved_key,
        now_unix_s: now / 1000,
    }))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "auth_reader_tests.rs"]
mod tests;
