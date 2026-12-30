//! Account-local proof admission and restore-preview listing.

use super::{read_routes, rows_sql, verified_fold, EngramAccountDo};
use crate::restore_preview::{
    self, DO_BACKUPS, DO_CHAIN, DO_OBJECT_GATE, INVALID_PROOF, UNAVAILABLE,
};
use crate::{hex, typed_error};
use engram_core::cloud::v3::decide::quarantine_deadline;
use rows_sql::{AccountRows, RowsError, SqlBackend, SqlParam, SqlRows, R};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use worker::{Method, Request, Response, Result};

const DEVICE_PAGE: usize = 12;
const RANK_PAGE: usize = 100;
const NEWEST_RANK_PAGE: usize = 8;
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
            .is_some_and(|path| matches!(path, DO_BACKUPS | DO_CHAIN | DO_OBJECT_GATE))
}

pub(in crate::account_do) fn is_chain(req: &Request) -> bool {
    req.method() == Method::Get && req.path().splitn(4, '/').nth(3) == Some(DO_CHAIN)
}

pub(super) fn dispatch<B: SqlBackend + 'static>(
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
    if is_chain(req) {
        if let Err(ms) = limits.admitted(now, restore_preview::internal_source(req)?) {
            return restore_preview::retry_after(ms);
        }
        return read_routes::serve(req, rows);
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
    let url = req.url()?;
    let Some((selection, cursor)) = Selection::parse(url.query_pairs()) else {
        return typed_error(400, "invalid_cursor");
    };
    let has_two_control_slots = roster.head_seq < rows_sql::CONTROL_CHAIN_CAPACITY as u64 - 2;
    Response::from_json(
        &backups(rows, selection, cursor, now, has_two_control_slots).map_err(row_error)?,
    )
}

pub(super) fn restore_unavailable<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(rows.registers()?.purging || crate::v3::wipe::unfinished(rows)?)
}

fn row_error(error: RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

#[derive(Clone, Copy)]
enum Selection {
    Computers,
    Device([u8; 16]),
    Exact([u8; 16], [u8; 16], [u8; 32]),
}

impl Selection {
    fn parse<'a>(
        pairs: impl Iterator<Item = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)>,
    ) -> Option<(Self, Option<Cursor>)> {
        let (mut device, mut manifest, mut hash, mut cursor) = (None, None, None, None);
        for (name, value) in pairs {
            match name.as_ref() {
                "device" if device.is_none() => {
                    device = Some(restore_preview::canonical_hex(&value)?)
                }
                "manifest_id" if manifest.is_none() => {
                    manifest = Some(restore_preview::canonical_hex(&value)?)
                }
                "commit_hash" if hash.is_none() => {
                    hash = Some(restore_preview::canonical_hex(&value)?)
                }
                "cursor" if cursor.is_none() => cursor = Some(value),
                _ => return None,
            }
        }
        let selection = match (device, manifest, hash) {
            (None, None, None) => Self::Computers,
            (Some(device), None, None) => Self::Device(device),
            (Some(device), Some(manifest), Some(hash)) => Self::Exact(device, manifest, hash),
            _ => return None,
        };
        let cursor = match cursor {
            Some(cursor) => Some(Cursor::decode(selection, &cursor)?),
            None => None,
        };
        Some((selection, cursor))
    }

    fn tag(self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("engram/restore-preview-cursor/v1");
        match self {
            Self::Computers => h.update(&[0]),
            Self::Device(device) => h.update(&[1]).update(&device),
            Self::Exact(device, id, hash) => {
                h.update(&[2]).update(&device).update(&id).update(&hash)
            }
        };
        *h.finalize().as_bytes()
    }
}

#[derive(Clone, Copy)]
struct Cursor {
    device: [u8; 16],
    // Zero advances to the next device; otherwise resume below this rank.
    rank: u64,
}

impl Cursor {
    fn decode(selection: Selection, value: &str) -> Option<Self> {
        let bytes = restore_preview::canonical_hex::<56>(value)?;
        if bytes[..32] != selection.tag() {
            return None;
        }
        let device = bytes[32..48].try_into().ok()?;
        let rank = u64::from_be_bytes(bytes[48..].try_into().ok()?);
        crate::bounded_sql_integer(rank).ok()?;
        match selection {
            Selection::Computers => (),
            Selection::Device(wanted) | Selection::Exact(wanted, ..)
                if device == wanted && rank > 0 => {}
            _ => return None,
        }
        Some(Self { device, rank })
    }

    fn encode(self, selection: Selection) -> String {
        format!(
            "{}{}{:016x}",
            hex(&selection.tag()),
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
    head_hash: Option<serde_bytes::ByteBuf>,
    published_at: u64,
    state: u8,
    quarantined_at: Option<u64>,
    object_count: u64,
    new_bytes: Option<u64>,
    size_bytes: Option<u64>,
}

impl BackupRow {
    fn restorable(&self, now: u64) -> bool {
        self.published_at != 0
            && self.head_hash.is_some()
            && (self.state == 0
                || (self.state == 1
                    && self
                        .quarantined_at
                        .is_some_and(|at| quarantine_deadline(at) > now)))
    }

    fn device(&self) -> R<[u8; 16]> {
        self.device.as_ref().try_into().map_err(|_| corrupt())
    }

    fn into_json(self) -> R<([u8; 16], Value)> {
        let device = self.device()?;
        let mut value = json!({
            "device": hex(&device), "rank": self.rank, "captured_at": self.published_at,
            "manifest_id": hex(&self.manifest_id), "commit_hash": hex(&self.head_hash.ok_or_else(corrupt)?),
            "state": if self.state == 0 { "retained" } else { "quarantined" },
        });
        if self.state == 1 {
            value["restorable_until"] =
                quarantine_deadline(self.quarantined_at.ok_or_else(corrupt)?).into();
        }
        if let Some(new_bytes) = self.new_bytes {
            value["object_count"] = self.object_count.into();
            value["new_bytes"] = new_bytes.into();
        }
        if let Some(size_bytes) = self.size_bytes {
            value["size_bytes"] = size_bytes.into();
        }
        Ok((device, value))
    }
}

fn ranks<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: [u8; 16],
    below: u64,
    limit: usize,
) -> R<(Vec<BackupRow>, Option<Cursor>)> {
    let mut args = vec![SqlParam::Blob(device.to_vec())];
    let bound = if below > 0 {
        crate::bounded_sql_integer(below).map_err(|_| corrupt())?;
        args.push(SqlParam::Integer(below as i64));
        "AND rank<?"
    } else {
        ""
    };
    // Apply the bound to raw primary-key rows, including expired and
    // unpublished ones; filtering in SQL before LIMIT can scan all ranks.
    let result = rows.counting().query_typed::<BackupRow>(&format!(
        "SELECT device,rank,manifest_id,head_hash,published_at,state,quarantined_at,object_count,new_bytes,size_bytes
         FROM v3_generations WHERE device=? {bound} ORDER BY rank DESC LIMIT {}", limit + 1), &args).map_err(RowsError::Storage)?;
    let more = result.len() > limit;
    let result: Vec<_> = result
        .into_iter()
        .take(limit)
        .map(|row| row.into_inner())
        .collect();
    let next = result.last().filter(|_| more).map(|row| Cursor {
        device,
        rank: row.rank,
    });
    Ok((result, next))
}

#[derive(Deserialize)]
struct BackupDevice {
    device: serde_bytes::ByteBuf,
}

fn computers<B: SqlBackend>(
    rows: &SqlRows<B>,
    cursor: Option<Cursor>,
    now: u64,
) -> R<(Vec<BackupRow>, Option<Cursor>)> {
    let mut args = Vec::new();
    let bound = if let Some(cursor) = cursor {
        args.push(SqlParam::Blob(cursor.device.to_vec()));
        if cursor.rank > 0 {
            "WHERE device>=?"
        } else {
            "WHERE device>?"
        }
    } else {
        ""
    };
    // Publishing creates the per-device floor row. The key survives roster
    // removal, so this walk includes restorable copies of removed computers.
    let devices = rows
        .counting()
        .query_typed::<BackupDevice>(
            &format!(
                "SELECT device FROM v3_floors {bound} ORDER BY device LIMIT {}",
                DEVICE_PAGE + 1
            ),
            &args,
        )
        .map_err(RowsError::Storage)?;
    let has_more = devices.len() > DEVICE_PAGE;
    let mut page = Vec::new();
    let mut next = None;
    for row in devices.into_iter().take(DEVICE_PAGE) {
        let device = row
            .into_inner()
            .device
            .as_ref()
            .try_into()
            .map_err(|_| corrupt())?;
        let below = cursor.filter(|c| c.device == device).map_or(0, |c| c.rank);
        let (ranks, unfinished) = ranks(rows, device, below, NEWEST_RANK_PAGE)?;
        if let Some(found) = ranks.into_iter().find(|row| row.restorable(now)) {
            page.push(found);
        } else if unfinished.is_some() {
            return Ok((page, unfinished));
        }
        next = has_more.then_some(Cursor { device, rank: 0 });
    }
    Ok((page, next))
}

fn backups<B: SqlBackend>(
    rows: &SqlRows<B>,
    selection: Selection,
    cursor: Option<Cursor>,
    now: u64,
    has_two_control_slots: bool,
) -> R<Value> {
    // Accounts that predate v3 have no restorable v3 backups.
    let (page, next) = if crate::v3::retention::ready(rows)? {
        match selection {
            Selection::Computers => computers(rows, cursor, now)?,
            Selection::Device(device) | Selection::Exact(device, ..) => {
                let (ranks, next) = ranks(rows, device, cursor.map_or(0, |c| c.rank), RANK_PAGE)?;
                let live = ranks.into_iter().filter(|row| row.restorable(now));
                if let Selection::Exact(_, id, hash) = selection {
                    // The stored head hash authenticates the root; the publish
                    // request's own commit hash is a different field.
                    let found = live
                        .filter(|row| {
                            row.manifest_id.as_ref() == id
                                && row
                                    .head_hash
                                    .as_ref()
                                    .is_some_and(|stored| stored.as_ref() == hash.as_slice())
                        })
                        .take(1)
                        .collect::<Vec<_>>();
                    let next = next.filter(|_| found.is_empty());
                    (found, next)
                } else {
                    (live.collect(), next)
                }
            }
        }
    } else {
        (Vec::new(), None)
    };
    let page = page
        .into_iter()
        .map(BackupRow::into_json)
        .collect::<R<Vec<_>>>()?;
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
        "device_names": device_names, "next_cursor": next.map(|cursor| cursor.encode(selection)),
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
