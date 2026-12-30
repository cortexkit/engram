//! Account-local proof admission and restore-preview listing.

use super::{rows_sql, verified_fold, EngramAccountDo};
use crate::restore_preview::{self, DO_BACKUPS, DO_OBJECT_GATE, INVALID_PROOF, UNAVAILABLE};
use crate::{hex, typed_error};
use engram_core::cloud::v3::decide::{quarantine_deadline, QUARANTINE_GRACE_MS};
use rows_sql::{AccountRows, RowsError, SqlBackend, SqlParam, SqlRows, R};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use worker::{Method, Request, Response, Result};

const PAGE: usize = 100;
const WINDOW_MS: u64 = 60_000;
const ACCOUNT_PER_MINUTE: u16 = 1200;
const DEVICE_PER_MINUTE: u16 = 300;
const ADDRESS_PER_MINUTE: u16 = 300;
// Only account-issued device IDs can occupy this map. Cap concurrent entries
// as well as requests per entry so a minute of abuse can't exhaust memory.
const MAX_DEVICES_PER_WINDOW: usize = 4096;

#[derive(Default)]
pub(in crate::account_do) struct Limits {
    window: u64,
    account: u16,
    devices: BTreeMap<[u8; 16], u16>,
    addresses: BTreeMap<IpAddr, u16>,
}

impl Limits {
    fn attempt(&mut self, now: u64, device: [u8; 16]) -> std::result::Result<(), u64> {
        let window = now / WINDOW_MS;
        if self.window != window {
            *self = Self {
                window,
                ..Self::default()
            };
        }
        let retry = WINDOW_MS - now % WINDOW_MS;
        if !self.devices.contains_key(&device) && self.devices.len() >= MAX_DEVICES_PER_WINDOW {
            return Err(retry);
        }
        let count = self.devices.entry(device).or_default();
        if *count >= DEVICE_PER_MINUTE {
            return Err(retry);
        }
        *count += 1;
        Ok(())
    }

    fn admitted(&mut self, now: u64, address: Option<IpAddr>) -> std::result::Result<(), u64> {
        let retry = WINDOW_MS - now % WINDOW_MS;
        if self.account >= ACCOUNT_PER_MINUTE {
            return Err(retry);
        }
        if let Some(address) = address {
            let count = self.addresses.entry(address).or_default();
            if *count >= ADDRESS_PER_MINUTE {
                return Err(retry);
            }
            *count += 1;
        }
        self.account += 1;
        Ok(())
    }
}

pub(in crate::account_do) fn is_preview(req: &Request) -> bool {
    req.method() == Method::Get
        && req
            .path()
            .splitn(4, '/')
            .nth(3)
            .is_some_and(|path| matches!(path, DO_BACKUPS | DO_OBJECT_GATE))
}

pub(super) fn dispatch<B: SqlBackend>(
    req: &Request,
    rows: &SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    if !restore_preview::enabled(&account_do.env) {
        return Response::error("not found", 404);
    }
    let Some(token) = restore_preview::internal_token(req)? else {
        return typed_error(401, "invalid_restore_token");
    };
    if !restore_preview::token_matches_path(req, &token) {
        return typed_error(403, restore_preview::ACCOUNT_MISMATCH);
    }
    let now = crate::request_now(req, &account_do.env)?;
    if token.expires_at_unix_s <= now / 1000 {
        return typed_error(401, "invalid_restore_token");
    }
    let mut limits = account_do.restore_preview_limits.borrow_mut();
    if let Err(ms) = limits.attempt(now, token.device) {
        return restore_preview::retry_after(ms);
    }
    if restore_unavailable(rows).map_err(row_error)? {
        return typed_error(403, UNAVAILABLE);
    }
    let Some((head, signature)) = restore_preview::proof_headers(req)? else {
        return typed_error(403, INVALID_PROOF);
    };
    let fold = verified_fold(rows, Some(&account_do.verified_fold)).map_err(row_error)?;
    let roster = fold.state();
    if roster.head != head {
        return typed_error(409, "control_head_mismatch");
    }
    if roster.account_id != token.account
        || !engram_core::restore_preview::verify_proof(
            roster.recovery_authority,
            token.account,
            head,
            token.jti,
            signature,
        )
    {
        return typed_error(403, INVALID_PROOF);
    }
    if let Err(ms) = limits.admitted(now, restore_preview::internal_source(req)?) {
        return restore_preview::retry_after(ms);
    }
    drop(limits);
    if req.path().ends_with(DO_OBJECT_GATE) {
        return Ok(Response::empty()?.with_status(204));
    }
    let mut cursor = None;
    for (name, value) in req.url()?.query_pairs() {
        let Some(decoded) = Cursor::decode(&value).filter(|_| name == "cursor" && cursor.is_none())
        else {
            return typed_error(400, "invalid_cursor");
        };
        cursor = Some(decoded);
    }
    let has_two_control_slots = roster.head_seq < rows_sql::CONTROL_CHAIN_CAPACITY as u64 - 2;
    Response::from_json(&backups(rows, cursor, now, has_two_control_slots).map_err(row_error)?)
}

pub(super) fn restore_unavailable<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(rows.registers()?.purging || crate::v3::wipe::unfinished(rows)?)
}

fn row_error(error: RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

struct Cursor {
    captured_at: u64,
    device: [u8; 16],
    rank: u64,
}

impl Cursor {
    fn decode(value: &str) -> Option<Self> {
        let bytes = restore_preview::canonical_hex::<32>(value)?;
        Self::new(
            u64::from_be_bytes(bytes[..8].try_into().ok()?),
            bytes[8..24].try_into().ok()?,
            u64::from_be_bytes(bytes[24..].try_into().ok()?),
        )
    }

    fn new(captured_at: u64, device: [u8; 16], rank: u64) -> Option<Self> {
        crate::bounded_sql_integer(captured_at).ok()?;
        crate::bounded_sql_integer(rank).ok()?;
        Some(Self {
            captured_at,
            device,
            rank,
        })
    }

    fn encode(&self) -> String {
        format!(
            "{:016x}{}{:016x}",
            self.captured_at,
            hex(&self.device),
            self.rank
        )
    }
}

#[derive(Deserialize)]
struct BackupRow {
    device: serde_bytes::ByteBuf,
    rank: u64,
    manifest_id: serde_bytes::ByteBuf,
    head_hash: serde_bytes::ByteBuf,
    published_at: u64,
    state: u8,
    quarantined_at: Option<u64>,
    object_count: u64,
    new_bytes: Option<u64>,
    size_bytes: Option<u64>,
}

fn backups<B: SqlBackend>(
    rows: &SqlRows<B>,
    cursor: Option<Cursor>,
    now: u64,
    has_two_control_slots: bool,
) -> R<Value> {
    let mut page = Vec::new();
    let mut next_cursor = None;
    // Accounts that predate v3 have no restorable v3 backups.
    if crate::v3::retention::ready(rows)? {
        let now_param = SqlParam::Integer(now.min(crate::MAX_SQL_INTEGER) as i64);
        let mut args = vec![SqlParam::Integer(QUARANTINE_GRACE_MS as i64), now_param];
        let next_page = if let Some(cursor) = cursor {
            args.extend([
                SqlParam::Integer(cursor.captured_at as i64),
                SqlParam::Blob(cursor.device.to_vec()),
                SqlParam::Integer(cursor.rank as i64),
            ]);
            "AND (published_at,device,rank)<(?,?,?)"
        } else {
            ""
        };
        // head_hash authenticates the signed root. commit_hash is the replay
        // identity of the publish request, not the root's hash.
        let rows = rows.counting().query_typed::<BackupRow>(&format!(
            "SELECT device,rank,manifest_id,head_hash,published_at,state,quarantined_at,object_count,new_bytes,size_bytes
             FROM v3_generations WHERE published_at>0 AND head_hash IS NOT NULL
             AND (state=0 OR (state=1 AND quarantined_at+?>?)) {next_page}
             ORDER BY published_at DESC,device DESC,rank DESC LIMIT {}", PAGE + 1), &args).map_err(RowsError::Storage)?;
        let has_next = rows.len() > PAGE;
        for row in rows.into_iter().take(PAGE) {
            let row = row.into_inner();
            let device: [u8; 16] = row.device.as_ref().try_into().map_err(|_| corrupt())?;
            let mut value = json!({
                "device": hex(&device), "rank": row.rank, "captured_at": row.published_at,
                "manifest_id": hex(&row.manifest_id), "commit_hash": hex(&row.head_hash),
                "state": if row.state == 0 { "retained" } else { "quarantined" },
            });
            if row.state == 1 {
                value["restorable_until"] =
                    quarantine_deadline(row.quarantined_at.ok_or_else(corrupt)?).into();
            }
            if let Some(new_bytes) = row.new_bytes {
                value["object_count"] = row.object_count.into();
                value["new_bytes"] = new_bytes.into();
            }
            if let Some(size_bytes) = row.size_bytes {
                value["size_bytes"] = size_bytes.into();
            }
            page.push((device, value));
            if has_next && page.len() == PAGE {
                next_cursor = Some(
                    Cursor::new(row.published_at, device, row.rank)
                        .ok_or_else(corrupt)?
                        .encode(),
                );
            }
        }
    }
    let devices = page
        .iter()
        .map(|(device, _)| *device)
        .collect::<BTreeSet<_>>();
    let device_names = if devices.is_empty() {
        Vec::new()
    } else {
        let placeholders = std::iter::repeat_n("?", devices.len())
            .collect::<Vec<_>>()
            .join(",");
        let args = devices
            .into_iter()
            .map(|device| SqlParam::Blob(device.to_vec()))
            .collect::<Vec<_>>();
        rows.read_device_names(
            &format!("SELECT device,epoch,sealed FROM v3_device_names WHERE device IN ({placeholders}) ORDER BY device"),
            &args,
        )?.into_iter().map(|record| {
            json!({
                "device": hex(&record.device), "epoch": record.epoch, "sealed": hex(&record.sealed),
            })
        })
        .collect::<Vec<_>>()
    };
    Ok(json!({
        "backups": page.into_iter().map(|(_, row)| row).collect::<Vec<_>>(),
        "device_names": device_names, "next_cursor": next_cursor,
        "has_two_control_slots": has_two_control_slots,
    }))
}

fn corrupt() -> RowsError {
    RowsError::Storage("invalid restore-preview row".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_preview_only_admitted_proofs_spend_shared_limits() {
        let mut limits = Limits::default();
        let now = 60_100;
        for id in 1..=5 {
            for _ in 0..DEVICE_PER_MINUTE {
                assert_eq!(limits.attempt(now, [id; 16]), Ok(()));
            }
            assert_eq!(limits.attempt(now, [id; 16]), Err(59_900));
        }
        assert_eq!(limits.account, 0);
        assert!(limits.addresses.is_empty());
        let address = "192.0.2.1".parse().unwrap();
        for _ in 0..ADDRESS_PER_MINUTE {
            assert_eq!(limits.admitted(now, Some(address)), Ok(()));
        }
        assert_eq!(limits.admitted(now, Some(address)), Err(59_900));
        assert_eq!(limits.account, ADDRESS_PER_MINUTE);
        for _ in ADDRESS_PER_MINUTE..ACCOUNT_PER_MINUTE {
            assert_eq!(limits.admitted(now, None), Ok(()));
        }
        assert_eq!(limits.admitted(now, None), Err(59_900));
        assert_eq!(limits.attempt(120_000, [1; 16]), Ok(()));
        assert_eq!(limits.admitted(120_000, Some(address)), Ok(()));
    }
}
