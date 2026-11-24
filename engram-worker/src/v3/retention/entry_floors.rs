use super::*;
use engram_core::cloud::rows::RosterState;
use serde_json::{json, Value};

const FLOOR_PAGE_ROWS: usize = 32;

pub(super) fn live_entries<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    roster: &RosterState,
) -> R<BTreeMap<Id, u8>> {
    if !roster.devices.contains(&device) {
        return Ok(BTreeMap::new());
    }
    let head = crate::v3::store::SqlStore::existing(rows)
        .head(device)
        .map_err(core_error)?;
    #[derive(Deserialize)]
    struct Head {
        rank: u64,
        manifest_id: serde_bytes::ByteBuf,
    }
    // Seek by the device/rank primary key, but never use an older publication
    // to decide liveness if the newest rank is not the device's actual head.
    let newest = query::<_, Head>(
        rows,
        "SELECT rank,manifest_id FROM v3_generations WHERE device=? ORDER BY rank DESC LIMIT 1",
        &[blob(device)],
    )?
    .pop();
    match (head, newest) {
        (Some(head), Some(newest)) if newest.manifest_id.as_ref() == head => {
            Ok(generation_metadata(rows, device, newest.rank)?
                .ok_or_else(corrupt)?
                .entries)
        }
        (None, None) => Ok(BTreeMap::new()),
        _ => Err(corrupt()),
    }
}

pub(super) fn response<B: SqlBackend>(
    req: &Request,
    rows: &SqlRows<B>,
    params: &BTreeMap<String, String>,
) -> Result<Response> {
    let Some(caller) = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)?
        .and_then(|s| crate::decode_hex::<16>(&s))
    else {
        return crate::typed_error(403, "device_token_required");
    };
    let result = (|| {
        let roster = rows.roster()?;
        if !roster.devices.contains(&caller) {
            return Err(RowsError::Conflict("device_not_enrolled".into()));
        }
        if params.is_empty() || (params.len() == 1 && params.contains_key("after")) {
            return page(
                rows,
                &roster,
                caller,
                params.get("after").map(String::as_str),
            );
        }
        if let (2, Some(device), Some(entry)) =
            (params.len(), params.get("device"), params.get("entry"))
        {
            let device = crate::decode_hex::<16>(device).ok_or_else(invalid_query)?;
            let entry = crate::decode_hex::<16>(entry).ok_or_else(invalid_query)?;
            if live_entries(rows, device, &roster)?.contains_key(&entry) {
                return Err(RowsError::Conflict("floor_entry_live".into()));
            }
            let rank = floors(rows, device)?
                .get(&entry)
                .filter(|f| f.captured > f.released)
                .ok_or_else(|| RowsError::Conflict("floor_rank_stale".into()))?
                .captured;
            let values = floor_values(
                rows,
                device,
                device_status(&roster, caller, device),
                [(entry, rank)],
            )?;
            return Ok(json!({"rows":values,"next":null}));
        }
        Err(invalid_query())
    })();
    match result {
        Ok(value) => Response::from_json(&value),
        Err(error) => row_response(error),
    }
}

fn invalid_query() -> RowsError {
    RowsError::InvalidInput("invalid_entry_floors_query".into())
}

fn device_status(roster: &RosterState, caller: Id, device: Id) -> &'static str {
    if caller == device {
        "thisDevice"
    } else if roster.devices.contains(&device) {
        "enrolledDevice"
    } else {
        "removedDevice"
    }
}

fn page<B: SqlBackend>(
    rows: &SqlRows<B>,
    roster: &RosterState,
    caller: Id,
    after: Option<&str>,
) -> R<Value> {
    let (after_device, after_entry) = match after {
        Some(cursor) => {
            let (device, entry) = match cursor.split_once('.') {
                Some((device, "~")) => (device, None),
                Some((device, entry)) => (
                    device,
                    Some(crate::decode_hex::<16>(entry).ok_or_else(invalid_query)?),
                ),
                None => return Err(invalid_query()),
            };
            (
                Some(crate::decode_hex::<16>(device).ok_or_else(invalid_query)?),
                entry,
            )
        }
        None => (None, None),
    };
    #[derive(Deserialize)]
    struct Device {
        device: serde_bytes::ByteBuf,
    }
    // One device's floor blob per page. Resume within that blob by entry
    // pseudonym, or seek to the next device by the table's primary key.
    let device = if let (Some(device), Some(_)) = (after_device, after_entry) {
        device
    } else {
        let next = match after_device {
            Some(device) => query::<_, Device>(
                rows,
                "SELECT device FROM v3_floors WHERE device>? ORDER BY device LIMIT 1",
                &[blob(device)],
            )?,
            None => query::<_, Device>(
                rows,
                "SELECT device FROM v3_floors ORDER BY device LIMIT 1",
                &[],
            )?,
        };
        let Some(next) = next.first() else {
            return Ok(json!({"rows":[],"next":null}));
        };
        next.device.as_ref().try_into().map_err(|_| corrupt())?
    };
    use std::ops::Bound::{Excluded, Unbounded};
    let floors = floors(rows, device)?;
    let live = live_entries(rows, device, roster)?;
    let mut page = floors
        .range((after_entry.map_or(Unbounded, Excluded), Unbounded))
        .filter(|(entry, f)| f.captured > f.released && !live.contains_key(*entry))
        .map(|(&entry, f)| (entry, f.captured))
        .take(FLOOR_PAGE_ROWS + 1)
        .collect::<Vec<_>>();
    let device_hex = crate::hex(&device);
    let next = if page.len() > FLOOR_PAGE_ROWS {
        page.pop();
        format!("{device_hex}.{}", crate::hex(&page[FLOOR_PAGE_ROWS - 1].0))
    } else {
        format!("{device_hex}.~")
    };
    let values = floor_values(rows, device, device_status(roster, caller, device), page)?;
    Ok(json!({"rows":values,"next":next}))
}

fn floor_values<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    device_status: &str,
    floors: impl IntoIterator<Item = (Id, u64)>,
) -> R<Vec<Value>> {
    #[derive(Deserialize)]
    struct Manifest {
        manifest_id: serde_bytes::ByteBuf,
        head_hash: serde_bytes::ByteBuf,
    }
    let mut manifests = BTreeMap::new();
    let mut values = Vec::new();
    for (entry, rank) in floors {
        let manifest = match manifests.entry(rank) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(
                query::<_, Manifest>(
                    rows,
                    "SELECT manifest_id,head_hash FROM v3_generations WHERE device=? AND rank=?",
                    &[blob(device), number(rank)?],
                )?
                .pop()
                .ok_or_else(corrupt)?,
            ),
        };
        values.push(json!({
            "device": crate::hex(&device),
            "device_status": device_status,
            "entry": crate::hex(&entry),
            "rank": rank,
            "manifest_id": crate::hex(&manifest.manifest_id),
            "commit_hash": crate::hex(&manifest.head_hash),
        }));
    }
    Ok(values)
}
