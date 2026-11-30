use super::*;
use crate::account_do::routes_v2::restore_routes::MAX_ACCOUNT_PINS;
use crate::rows_sql::task_kinds::PIN_SWEEP;
use serde::Serialize;

#[derive(Default, Deserialize, Serialize)]
struct Cursor {
    scan: u64,
    remove: bool,
    after: Option<(Id, u64)>,
}

fn cursor<B: SqlBackend>(rows: &SqlRows<B>) -> R<Cursor> {
    let Some(value) = query::<_, Scan>(
        rows,
        "SELECT cursor FROM v2_tasks WHERE kind=? AND task_key=''",
        &[TASK.into()],
    )?
    .pop()
    .and_then(|row| row.cursor) else {
        return Ok(Cursor::default());
    };
    // Older task rows stored only the completed-scan counter.
    if let Ok(scan) = value.parse() {
        return Ok(Cursor {
            scan,
            ..Default::default()
        });
    }
    serde_json::from_str(&value).map_err(storage)
}

fn save_cursor<B: SqlBackend>(rows: &SqlRows<B>, cursor: &Cursor) -> R<()> {
    let encoded = if cursor.after.is_none() && !cursor.remove {
        cursor.scan.to_string()
    } else {
        serde_json::to_string(cursor).map_err(storage)?
    };
    exec(
        rows,
        "UPDATE v2_tasks SET cursor=? WHERE kind=? AND task_key=''",
        &[encoded.into(), TASK.into()],
    )
}

pub(super) fn scan_number<B: SqlBackend>(rows: &SqlRows<B>) -> R<u64> {
    Ok(cursor(rows)?.scan)
}

pub(super) fn scan_completed<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    let mut state = cursor(rows)?;
    state.scan = state.scan.checked_add(1).ok_or_else(corrupt)?;
    arm(rows, now)?;
    save_cursor(rows, &state)
}

fn generation_page<B: SqlBackend>(rows: &SqlRows<B>, state: &Cursor) -> R<Vec<Meta>> {
    let (device, rank) = state
        .after
        .map_or((SqlParam::Blob(vec![]), 0), |(d, r)| (blob(d), r));
    let rank = number(rank)?;
    const COLS: &str = "device,rank,manifest_id,published_at,state,quarantined_at,set_version";
    let from = if state.remove {
        "v3_generations INDEXED BY v3_generations_state_key WHERE state=3 AND"
    } else {
        "v3_generations WHERE"
    };
    query(
        rows,
        &format!("SELECT {COLS} FROM {from} (device,rank)>(?,?) ORDER BY device,rank LIMIT {PAGE}"),
        &[device, rank],
    )
}

/// The extra row detects a pre-cap account, where no partial source view is
/// safe. Expiry, not retention, closes its surplus reservations.
fn sources<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<BTreeSet<GenerationKey>>> {
    let ids = super::super::settlement::open_reservations(rows)?;
    if ids.len() > super::super::settlement::OPEN_RESERVATION_CAP {
        return Ok(None);
    }
    let store = super::super::store::SqlStore::existing(rows);
    let mut sources = BTreeSet::new();
    for id in ids {
        sources.extend(
            store
                .reservation(id)
                .map_err(core_error)?
                .ok_or_else(corrupt)?
                .sources,
        );
    }
    Ok(Some(sources))
}

fn live_pin<B: SqlBackend>(rows: &SqlRows<B>, key: GenerationKey, now: u64) -> R<bool> {
    Ok(!query::<_, serde::de::IgnoredAny>(
        rows,
        "SELECT 1 FROM v2_pins INDEXED BY v2_pins_v3_generation
         WHERE device=? AND rank=? AND expires_at>? AND length(scope)>0 LIMIT 1",
        &[blob(key.device), number(key.rank)?, number(now)?],
    )?
    .is_empty())
}

fn active_floor<B: SqlBackend>(rows: &SqlRows<B>, key: GenerationKey) -> R<bool> {
    if !query::<_, serde::de::IgnoredAny>(
        rows,
        "SELECT 1 FROM v3_entry_floors WHERE device=? AND rank=? AND rank<>released LIMIT 1",
        &[blob(key.device), number(key.rank)?],
    )?
    .is_empty()
    {
        return Ok(true);
    }
    // A row at another rank or marked released masks its legacy entry.
    for batch in legacy_rank_entries(rows, key.device, key.rank)?.chunks(FLOOR_LOOKUP_BATCH) {
        if named_floor_rows(rows, key.device, batch)?.len() < batch.len() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn key(g: &Meta) -> R<GenerationKey> {
    Ok(GenerationKey {
        device: g.device.as_slice().try_into().map_err(|_| corrupt())?,
        rank: g.rank,
    })
}

fn advance<B: SqlBackend>(rows: &SqlRows<B>, now: u64, state: &mut Cursor) -> R<u64> {
    let Some(sources) = sources(rows)? else {
        return Ok(now.saturating_add(HOUR));
    };
    let store = super::super::store::SqlStore::existing(rows);
    let policy = rows.registers()?;
    let page = generation_page(rows, state)?;
    let mut keep_floors = BTreeMap::new();
    for g in &page {
        let key = key(g)?;
        if sources.contains(&key)
            || store
                .head(key.device)
                .map_err(core_error)?
                .is_some_and(|id| id.as_slice() == g.manifest_id)
        {
            continue;
        }
        match g.state {
            0 if policy.retention_keep_generations > 0 => {
                let cutoff =
                    match keep_floors.entry(key.device) {
                        std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            #[derive(Deserialize)]
                            struct Rank {
                                rank: u64,
                            }
                            let rank = query::<_, Rank>(rows,
                            "SELECT rank FROM v3_generations INDEXED BY v3_generations_state_key
                             WHERE state=0 AND device=? ORDER BY rank DESC LIMIT 1 OFFSET ?",
                            &[blob(key.device), number(policy.retention_keep_generations - 1)?],
                        )?.pop().map(|row| row.rank).unwrap_or(0);
                            *entry.insert(rank)
                        }
                    };
                let age_ok = policy.retention_keep_days.is_none_or(|days| {
                    now >= u64::from(days) * DAY && g.published_at <= now - u64::from(days) * DAY
                });
                if g.rank < cutoff && age_ok {
                    transition(rows, g, 1, Some(now))?;
                }
            }
            1 if now
                >= g.quarantined_at
                    .ok_or_else(corrupt)?
                    .saturating_add(GRACE_MS)
                && !live_pin(rows, key, now)? =>
            {
                transition(rows, g, 2, None)?
            }
            2 if !live_pin(rows, key, now)? && !active_floor(rows, key)? => {
                transition(rows, g, 3, Some(state.scan))?
            }
            _ => {}
        }
    }
    let next = if page.len() == PAGE {
        let last = key(page.last().ok_or_else(corrupt)?)?;
        state.after = Some((last.device, last.rank));
        now
    } else {
        state.after = None;
        state.remove = !query::<_, serde::de::IgnoredAny>(rows,
            "SELECT 1 FROM v3_generations INDEXED BY v3_generations_state_key WHERE state=3 LIMIT 1", &[]
        )?.is_empty();
        if state.remove {
            now
        } else {
            now.saturating_add(HOUR)
        }
    };
    save_cursor(rows, state)?;
    Ok(next)
}

fn pending_pin_event<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
    watermark: u64,
) -> R<bool> {
    let targeted = query::<_, serde::de::IgnoredAny>(
        rows,
        "SELECT 1 FROM v3_pin_events INDEXED BY v3_pin_events_generation
         WHERE device=? AND rank=? AND event_seq>? LIMIT 1",
        &[blob(key.device), number(key.rank)?, number(watermark)?],
    )?;
    let legacy = query::<_, serde::de::IgnoredAny>(
        rows,
        "SELECT 1 FROM v3_pin_events INDEXED BY v3_pin_events_unscoped
         WHERE (device IS NULL OR rank IS NULL) AND event_seq>? LIMIT 1",
        &[number(watermark)?],
    )?;
    Ok(!targeted.is_empty() || !legacy.is_empty())
}

fn removable<B: SqlBackend>(
    rows: &SqlRows<B>,
    g: &Meta,
    key: GenerationKey,
    sources: &BTreeSet<GenerationKey>,
    now: u64,
    scan: u64,
    watermark: u64,
) -> R<bool> {
    Ok(g.state == 3
        && scan > g.quarantined_at.ok_or_else(corrupt)?
        && !sources.contains(&key)
        && !live_pin(rows, key, now)?
        && !active_floor(rows, key)?
        && super::super::store::SqlStore::existing(rows)
            .head(key.device)
            .map_err(core_error)?
            .is_none_or(|head| head.as_slice() != g.manifest_id)
        && !pending_pin_event(rows, key, watermark)?)
}

async fn remove_page<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
    mut state: Cursor,
) -> R<u64> {
    let Some((incarnation, page, candidates)) = rows.atomic(|| {
        let Some(sources) = sources(rows)? else {
            return Ok(None);
        };
        let incarnation = rows.registers()?.account_incarnation;
        let watermark = super::super::store::SqlStore::existing(rows)
            .registers()
            .map_err(core_error)?
            .watermark;
        let page = generation_page(rows, &state)?;
        let mut candidates = vec![];
        for g in &page {
            let key = key(g)?;
            if removable(rows, g, key, &sources, now, state.scan, watermark)? {
                if let Some(mirror) = generation_metadata(rows, key.device, key.rank)? {
                    candidates.push((key, mirror.key));
                } else {
                    worker::console_error!(
                        "generation removal refused: missing mirror key for rank {}",
                        key.rank
                    );
                }
            }
        }
        Ok(Some((incarnation, page, candidates)))
    })?
    else {
        return Ok(now.saturating_add(HOUR));
    };
    if !candidates.is_empty() {
        account
            .env
            .bucket("ENGRAM_OBJECTS")
            .map_err(storage)?
            .delete_multiple(candidates.iter().map(|(_, key)| key.clone()).collect())
            .await
            .map_err(storage)?;
        #[cfg(feature = "test-hooks")]
        super::super::hooks::after_await(account, super::super::hooks::CrashPoint::R2Delete)
            .map_err(storage)?;
    }
    rows.atomic(|| {
        if !ready(rows)? || rows.registers()?.account_incarnation != incarnation {
            return Ok(now.saturating_add(HOUR));
        }
        if !candidates.is_empty() {
            let Some(sources) = sources(rows)? else {
                return Ok(now.saturating_add(HOUR));
            };
            let scan = scan_number(rows)?;
            let watermark = super::super::store::SqlStore::existing(rows)
                .registers()
                .map_err(core_error)?
                .watermark;
            for (key, _) in candidates {
                // Re-read the current generation and every deletion fence in
                // the transaction that removes its rows, after the mirror I/O.
                let Some(g) = query::<_, Meta>(
                    rows,
                    "SELECT device,rank,manifest_id,published_at,state,quarantined_at,set_version
                     FROM v3_generations WHERE device=? AND rank=?",
                    &[blob(key.device), number(key.rank)?],
                )?
                .pop() else {
                    continue;
                };
                if !removable(rows, &g, key, &sources, now, scan, watermark)? {
                    continue;
                }
                let sets = super::super::set_store::SetStore::prepared(rows);
                sets.delete_set(OwnerKey::generation(key.device, key.rank, g.set_version))
                    .map_err(core_error)?;
                let mut payload = OwnerKey::generation(key.device, key.rank, 0);
                payload.kind |= 128;
                sets.delete_set(payload).map_err(core_error)?;
                exec(
                    rows,
                    "DELETE FROM v3_generations WHERE device=? AND rank=? AND state=3",
                    &[blob(key.device), number(key.rank)?],
                )?;
            }
            state.scan = scan;
        }
        let next = if page.len() == PAGE {
            let last = key(page.last().ok_or_else(corrupt)?)?;
            state.after = Some((last.device, last.rank));
            now
        } else {
            state.after = None;
            state.remove = false;
            now.saturating_add(HOUR)
        };
        save_cursor(rows, &state)?;
        Ok(next)
    })
}

pub(in crate::v3) async fn page<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<(Response, Option<u64>)> {
    if !ready(rows).map_err(worker_error)? {
        return Ok((Response::ok("legacy retention unchanged")?, None));
    }
    let mut state = cursor(rows).map_err(worker_error)?;
    let next = if state.remove {
        remove_page(rows, account, now, state).await
    } else {
        rows.atomic(|| advance(rows, now, &mut state))
    }
    .map_err(worker_error)?;
    Ok((Response::ok("retention complete")?, Some(next)))
}

fn pin_deadline<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<u64>> {
    #[derive(Deserialize)]
    struct Expiry {
        expires_at: u64,
    }
    Ok(query::<_, Expiry>(
        rows,
        "SELECT expires_at FROM v2_pins INDEXED BY v2_pins_v3_expiry
         WHERE length(scope)>0 ORDER BY expires_at,pin_id LIMIT 1",
        &[],
    )?
    .pop()
    .map(|row| row.expires_at))
}

pub(in crate::v3) fn arm_pin<B: SqlBackend>(rows: &SqlRows<B>, at: u64) -> R<()> {
    exec(
        rows,
        "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)
         ON CONFLICT(kind,task_key) DO UPDATE SET deadline=MIN(deadline,excluded.deadline)",
        &[PIN_SWEEP.into(), number(at)?],
    )
}

pub(crate) fn seed_pin_alarm<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    if ready(rows)? {
        if let Some(at) = pin_deadline(rows)? {
            arm_pin(rows, at)?;
        }
    }
    Ok(())
}

pub(in crate::v3) fn pin_page<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
) -> Result<(Response, Option<u64>)> {
    let next = rows
        .atomic(|| {
            if !ready(rows)? {
                return Ok(None);
            }
            #[derive(Deserialize)]
            struct Pin {
                #[serde(with = "serde_bytes")]
                pin_id: Vec<u8>,
            }
            let page = query::<_, Pin>(
                rows,
                "SELECT pin_id FROM v2_pins INDEXED BY v2_pins_v3_expiry
             WHERE length(scope)>0 AND expires_at<=? ORDER BY expires_at,pin_id LIMIT ?",
                &[number(now)?, number(MAX_ACCOUNT_PINS)?],
            )?;
            if !page.is_empty() {
                for pin in page {
                    delete_pin(
                        rows,
                        pin.pin_id.as_slice().try_into().map_err(|_| corrupt())?,
                    )?;
                }
                arm(rows, now)?;
            }
            Ok(pin_deadline(rows)?.map(|at| at.max(now)))
        })
        .map_err(worker_error)?;
    Ok((Response::ok("pin sweep complete")?, next))
}

fn storage(error: impl std::fmt::Display) -> RowsError {
    RowsError::Storage(error.to_string())
}

fn worker_error(error: RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

#[cfg(feature = "test-hooks")]
pub(super) async fn force<B: SqlBackend + 'static>(
    task: super::super::routes::AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    use super::super::{alarms, routes::AlarmTask};
    if !ready(rows).map_err(worker_error)? {
        return Response::ok("legacy retention unchanged");
    }
    match task {
        AlarmTask::PinSweep => {
            let retry = alarms::consume_for_test(rows, PIN_SWEEP, "", now).map_err(worker_error)?;
            let (response, next) = pin_page(rows, now)?;
            alarms::finish(rows, PIN_SWEEP, "", retry, next).map_err(worker_error)?;
            Ok(response)
        }
        AlarmTask::GenerationRemoval => {
            let mut state = cursor(rows).map_err(worker_error)?;
            state.remove = true;
            state.after = None;
            remove_page(rows, account, now, state)
                .await
                .map_err(worker_error)?;
            Response::ok("retention complete")
        }
        _ => {
            pin_page(rows, now)?;
            if query::<_, serde::de::IgnoredAny>(
                rows,
                "SELECT 1 FROM v2_tasks WHERE kind=? AND task_key='' AND deadline<=?",
                &[TASK.into(), number(now).map_err(worker_error)?],
            )
            .map_err(worker_error)?
            .is_empty()
            {
                return Response::ok("retention complete");
            }
            let retry = alarms::consume_for_test(rows, TASK, "", now).map_err(worker_error)?;
            let mut state = cursor(rows).map_err(worker_error)?;
            state.remove = false;
            state.after = None;
            let next = loop {
                let next = rows
                    .atomic(|| advance(rows, now, &mut state))
                    .map_err(worker_error)?;
                if next != now || state.after.is_none() {
                    break next;
                }
            };
            alarms::finish(rows, TASK, "", retry, Some(next)).map_err(worker_error)?;
            Response::ok("retention complete")
        }
    }
}
