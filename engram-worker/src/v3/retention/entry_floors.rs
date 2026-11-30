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
            let rank = named_floors(rows, device, &[entry])?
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
    // Resume within a device by entry pseudonym, or seek to the next device.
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
    let live = live_entries(rows, device, roster)?;
    let mut page = projected_page(rows, device, after_entry, &live)?;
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

fn projected_page<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    after_entry: Option<Id>,
    live: &BTreeMap<Id, u8>,
) -> R<Vec<(Id, u64)>> {
    use std::ops::Bound::{Excluded, Unbounded};
    const LIMIT: usize = FLOOR_PAGE_ROWS + 1;
    let legacy = legacy_floors(rows, device)?;
    let mut legacy = legacy
        .range((after_entry.map_or(Unbounded, Excluded), Unbounded))
        .filter(|(entry, floor)| floor.captured > floor.released && !live.contains_key(*entry));
    let mut page = BTreeMap::new();
    while page.len() < LIMIT {
        let batch: Vec<_> = legacy.by_ref().take(FLOOR_LOOKUP_BATCH).collect();
        if batch.is_empty() {
            break;
        }
        let names = batch.iter().map(|(entry, _)| **entry).collect::<Vec<_>>();
        let overrides = named_floor_rows(rows, device, &names)?;
        page.extend(
            batch
                .into_iter()
                .filter(|(entry, _)| !overrides.contains_key(*entry))
                .map(|(&entry, floor)| (entry, floor.captured)),
        );
    }

    let mut after = after_entry.map_or_else(|| blob([]), blob);
    let mut found = 0;
    while found < LIMIT {
        let batch = query::<_, EntryFloorRow>(rows,
            "SELECT entry,rank AS captured,released FROM v3_entry_floors WHERE device=? AND entry>? AND rank>released ORDER BY entry LIMIT ?",
            &[blob(device), after, number(LIMIT as u64)?])?;
        let done = batch.len() < LIMIT;
        let mut last = None;
        for row in batch {
            let (entry, floor) = row.decode()?;
            last = Some(entry);
            if !live.contains_key(&entry) {
                page.insert(entry, floor.captured);
                found += 1;
            }
        }
        if done {
            break;
        }
        after = blob(last.ok_or_else(corrupt)?);
    }
    Ok(page.into_iter().take(LIMIT).collect())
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
