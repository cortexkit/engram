use super::routes::Route;
use crate::account_do::{
    rows_sql::{AccountRows, Effect, RowsError, SqlBackend, SqlParam, SqlRows, TaskKind, R},
    EngramAccountDo,
};
use engram_core::cloud::v3::{
    decide::{self, GRACE_MS},
    idset::OwnerKey,
    refusal::Refusal,
    store::*,
    Id,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use worker::{Request, Response, Result};

const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;
const TASK: i64 = 100;
const PAGE: usize = 256;

fn number(value: u64) -> R<SqlParam> {
    i64::try_from(value)
        .map(SqlParam::Integer)
        .map_err(|_| RowsError::InvalidInput("integer_out_of_range".into()))
}
fn blob(value: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(value.as_ref().to_vec())
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    rows.counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)?;
    Ok(())
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    args: &[SqlParam],
) -> R<Vec<T>> {
    rows.counting()
        .query_typed::<T>(sql, args)
        .map(|v| v.into_iter().map(|v| v.into_inner()).collect())
        .map_err(RowsError::Storage)
}
fn corrupt() -> RowsError {
    RowsError::Storage("set_corrupt".into())
}
fn core_error(error: Refusal) -> RowsError {
    if error == Refusal::SetCorrupt {
        corrupt()
    } else {
        RowsError::Conflict(error.code().into())
    }
}

#[derive(Deserialize)]
struct Ready {
    v3_ready: i64,
}
pub(crate) fn ready<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(
        query::<_, Ready>(rows, "SELECT v3_ready FROM v2_registers WHERE id=1", &[])?
            .first()
            .is_some_and(|r| r.v3_ready != 0),
    )
}

#[derive(Clone, Copy, Default)]
struct Floor {
    captured: u64,
    released: u64,
}
type Floors = BTreeMap<Id, Floor>;

// v3_floors.floors is version 1: u32 version, u32 count, followed by
// sorted (16-byte entry pseudonym, u64 captured_rank, u64 released_rank).
// Then u32 generation count and sorted records: u64 rank, u32 UTF-8 mirror-key
// length, key bytes, u32 entry count, sorted (16-byte pseudonym, u8 disposition).
// Dispositions are the GenSet codes: 0 captured, 1 skipped, 2 excluded.
// Every integer is little-endian. Empty bytes denote the initial empty map.
// The separate head column belongs to publish and is never replaced here.
fn encode_floors(floors: &Floors) -> Vec<u8> {
    let mut out = 1u32.to_le_bytes().to_vec();
    out.extend((floors.len() as u32).to_le_bytes());
    for (entry, floor) in floors {
        out.extend(entry);
        out.extend(floor.captured.to_le_bytes());
        out.extend(floor.released.to_le_bytes());
    }
    out
}
fn decode_floors(bytes: &[u8]) -> R<Floors> {
    if bytes.is_empty() {
        return Ok(Floors::new());
    }
    if bytes.len() < 8 || bytes[..4] != 1u32.to_le_bytes() {
        return Err(corrupt());
    }
    let count = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| corrupt())?) as usize;
    if count > (bytes.len() - 8) / 32 {
        return Err(corrupt());
    }
    let end = 8 + count * 32;
    if bytes.len() < end {
        return Err(corrupt());
    }
    let mut out = Floors::new();
    let mut previous = None;
    for row in bytes[8..end].as_chunks::<32>().0 {
        let entry: Id = row[..16].try_into().map_err(|_| corrupt())?;
        if previous.is_some_and(|last| last >= entry) {
            return Err(corrupt());
        }
        previous = Some(entry);
        out.insert(
            entry,
            Floor {
                captured: u64::from_le_bytes(row[16..24].try_into().map_err(|_| corrupt())?),
                released: u64::from_le_bytes(row[24..32].try_into().map_err(|_| corrupt())?),
            },
        );
    }
    Ok(out)
}
#[derive(Deserialize)]
struct FloorRow {
    #[serde(with = "serde_bytes")]
    floors: Vec<u8>,
}
fn floors<B: SqlBackend>(rows: &SqlRows<B>, device: Id) -> R<Floors> {
    query::<_, FloorRow>(
        rows,
        "SELECT floors FROM v3_floors WHERE device=?",
        &[blob(device)],
    )?
    .pop()
    .map(|r| decode_floors(&r.floors))
    .unwrap_or_else(|| Ok(Floors::new()))
}
fn write_floors<B: SqlBackend>(rows: &SqlRows<B>, device: Id, floors: &Floors) -> R<()> {
    write_floor_state(rows, device, floors, &mirrors(rows, device)?)
}
#[derive(Clone)]
struct StoredGeneration {
    key: String,
    entries: BTreeMap<Id, u8>,
}
fn mirrors<B: SqlBackend>(rows: &SqlRows<B>, device: Id) -> R<BTreeMap<u64, StoredGeneration>> {
    let mut out = BTreeMap::new();
    if let Some(row) = query::<_, FloorRow>(
        rows,
        "SELECT floors FROM v3_floors WHERE device=?",
        &[blob(device)],
    )?
    .pop()
    {
        if row.floors.is_empty() {
            return Ok(out);
        }
        let entries = decode_floors(&row.floors)?;
        let mut bytes = &row.floors[8 + entries.len() * 32..];
        if bytes.is_empty() {
            return Ok(out);
        }
        if bytes.len() < 4 {
            return Err(corrupt());
        }
        let count = u32::from_le_bytes(bytes[..4].try_into().map_err(|_| corrupt())?);
        bytes = &bytes[4..];
        for _ in 0..count {
            if bytes.len() < 12 {
                return Err(corrupt());
            }
            let rank = u64::from_le_bytes(bytes[..8].try_into().map_err(|_| corrupt())?);
            let len = u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| corrupt())?) as usize;
            bytes = &bytes[12..];
            let key = String::from_utf8(bytes.get(..len).ok_or_else(corrupt)?.to_vec())
                .map_err(|_| corrupt())?;
            bytes = &bytes[len..];
            if bytes.len() < 4 {
                return Err(corrupt());
            }
            let count = u32::from_le_bytes(bytes[..4].try_into().map_err(|_| corrupt())?) as usize;
            bytes = &bytes[4..];
            if count > 4096 || count > bytes.len() / 17 {
                return Err(corrupt());
            }
            let mut entries = BTreeMap::new();
            for row in bytes[..count * 17].as_chunks::<17>().0 {
                let entry: Id = row[..16].try_into().map_err(|_| corrupt())?;
                if row[16] > 2 || entries.insert(entry, row[16]).is_some() {
                    return Err(corrupt());
                }
            }
            bytes = &bytes[count * 17..];
            if out
                .insert(rank, StoredGeneration { key, entries })
                .is_some()
            {
                return Err(corrupt());
            }
        }
        if !bytes.is_empty() {
            return Err(corrupt());
        }
    }
    Ok(out)
}
fn write_floor_state<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    floors: &Floors,
    mirrors: &BTreeMap<u64, StoredGeneration>,
) -> R<()> {
    let mut bytes = encode_floors(floors);
    bytes.extend((mirrors.len() as u32).to_le_bytes());
    for (rank, metadata) in mirrors {
        bytes.extend(rank.to_le_bytes());
        bytes.extend((metadata.key.len() as u32).to_le_bytes());
        bytes.extend(metadata.key.as_bytes());
        bytes.extend((metadata.entries.len() as u32).to_le_bytes());
        for (entry, disposition) in &metadata.entries {
            bytes.extend(entry);
            bytes.push(*disposition);
        }
    }
    exec(rows, "INSERT INTO v3_floors(device,floors) VALUES(?,?) ON CONFLICT(device) DO UPDATE SET floors=excluded.floors", &[blob(device),blob(bytes)])
}

/// Called inside the publish transaction with every entry's GenSet disposition.
/// Only Captured (0) entries move floors; Skipped (1) and Excluded (2) do not.
#[allow(dead_code)] // The publish commit calls this shared metadata boundary.
pub(crate) fn record_commit_floors<B: SqlBackend>(
    rows: &SqlRows<B>,
    account: &str,
    device: Id,
    rank: u64,
    pub_id: Id,
    entries: &[(Id, u8)],
) -> R<()> {
    if entries.len() > 4096 || entries.iter().any(|(_, d)| *d > 2) {
        return Err(RowsError::InvalidInput("invalid_generation_entries".into()));
    }
    let entries = entries.iter().copied().collect::<BTreeMap<_, _>>();
    let mut current = floors(rows, device)?;
    for (entry, disposition) in &entries {
        if *disposition != 0 {
            continue;
        }
        let floor = current.entry(*entry).or_default();
        if rank < floor.captured {
            return Err(corrupt());
        }
        floor.captured = rank;
    }
    let mut keys = mirrors(rows, device)?;
    keys.insert(
        rank,
        StoredGeneration {
            key: format!(
                "{account}/gen/{}/{rank:016}/{}",
                crate::hex(&device),
                crate::hex(&pub_id)
            ),
            entries,
        },
    );
    write_floor_state(rows, device, &current, &keys)
}

fn release_floor<B: SqlBackend>(rows: &SqlRows<B>, device: Id, entry: Id, rank: u64) -> R<()> {
    let mut current = floors(rows, device)?;
    let floor = current
        .get_mut(&entry)
        .filter(|f| f.captured == rank)
        .ok_or_else(|| RowsError::Conflict("floor_rank_stale".into()))?;
    floor.released = rank;
    write_floors(rows, device, &current)?;
    arm(rows, rows.request_time())
}

/// Bridge legacy lifecycle effects only after v3 has been enabled for the account.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn lifecycle_effect<B: SqlBackend>(rows: &SqlRows<B>, effect: &Effect) -> R<bool> {
    if !matches!(
        effect,
        Effect::SetFloorRelease { .. }
            | Effect::SetTask(crate::account_do::rows_sql::TaskRow {
                kind: TaskKind::Demotion,
                ..
            })
    ) || !ready(rows)?
    {
        return Ok(false);
    }
    match effect {
        Effect::SetFloorRelease {
            dev,
            entry,
            release,
        } => {
            super::store::SqlStore::new(rows).map_err(core_error)?;
            release_floor(rows, *dev, *entry, release.rank)?;
        }
        Effect::SetTask(task) => arm(rows, task.deadline)?,
        _ => unreachable!(),
    }
    Ok(true)
}

/// Commit and pin release bypass the periodic cadence by making the task due now.
pub(crate) fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    exec(rows, "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=MIN(deadline,excluded.deadline)", &[SqlParam::Integer(TASK),number(now)?])
}
#[derive(Deserialize)]
struct Deadline {
    deadline: u64,
}
pub(crate) fn due_task<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
) -> R<Option<super::routes::AlarmTask>> {
    if !ready(rows)? {
        return Ok(None);
    }
    Ok(query::<_, Deadline>(
        rows,
        "SELECT deadline FROM v2_tasks WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(TASK)],
    )?
    .first()
    .filter(|t| t.deadline <= now)
    .map(|_| super::routes::AlarmTask::Retention))
}

#[derive(Deserialize)]
struct StateRow {
    state: u8,
    quarantined_at: Option<u64>,
}
/// Mutable retention metadata is outside the immutable set BLOB, so transitions
/// change one row instead of rewriting all the generation's chunks.
pub(crate) fn overlay_generation<B: SqlBackend>(
    rows: &SqlRows<B>,
    mut generation: Generation,
) -> std::result::Result<Generation, Refusal> {
    let state = query::<_, StateRow>(
        rows,
        "SELECT state,quarantined_at FROM v3_generations WHERE device=? AND rank=?",
        &[
            blob(generation.key.device),
            number(generation.key.rank).map_err(|_| Refusal::SetCorrupt)?,
        ],
    )
    .map_err(|_| Refusal::SetCorrupt)?
    .pop()
    .ok_or(Refusal::SetCorrupt)?;
    generation.state = match state.state {
        0 => GenerationState::Retained,
        1 => GenerationState::Quarantined(state.quarantined_at.ok_or(Refusal::SetCorrupt)?),
        2 => GenerationState::Retired,
        3 => GenerationState::Removing,
        _ => return Err(Refusal::SetCorrupt),
    };
    generation.floors = floors(rows, generation.key.device)
        .map_err(|_| Refusal::SetCorrupt)?
        .into_iter()
        .filter(|(_, f)| f.captured == generation.key.rank && f.released != f.captured)
        .map(|(entry, _)| entry)
        .collect();
    Ok(generation)
}

/// Generation effects carry the current floor projection, but immutable set
/// payloads do not. Coalesce the projections into one row write per device.
pub(crate) fn generation_effect_floors<B: SqlBackend>(
    rows: &SqlRows<B>,
    effects: &[engram_core::cloud::v3::store::Effect],
) -> std::result::Result<(), Refusal> {
    let mut devices = BTreeMap::<Id, Floors>::new();
    for effect in effects {
        if let engram_core::cloud::v3::store::Effect::Generation(g) = effect {
            if let std::collections::btree_map::Entry::Vacant(entry) = devices.entry(g.key.device) {
                entry.insert(floors(rows, g.key.device).map_err(|_| Refusal::SetCorrupt)?);
            }
            let current = devices.get_mut(&g.key.device).ok_or(Refusal::SetCorrupt)?;
            for (entry, floor) in current.iter_mut() {
                if floor.captured == g.key.rank && !g.floors.contains(entry) {
                    floor.released = g.key.rank;
                }
            }
            for entry in &g.floors {
                let floor = current.entry(*entry).or_default();
                if floor.captured > g.key.rank {
                    return Err(Refusal::SetCorrupt);
                }
                floor.captured = g.key.rank;
                if floor.released == g.key.rank {
                    floor.released = 0;
                }
            }
        }
    }
    for (device, current) in devices {
        write_floors(rows, device, &current).map_err(|_| Refusal::SetCorrupt)?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct Scan {
    cursor: Option<String>,
}
fn scan_number<B: SqlBackend>(rows: &SqlRows<B>) -> R<u64> {
    query::<_, Scan>(
        rows,
        "SELECT cursor FROM v2_tasks WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(TASK)],
    )?
    .pop()
    .and_then(|r| r.cursor)
    .map(|s| s.parse().map_err(|_| corrupt()))
    .unwrap_or(Ok(0))
}
/// The sweep calls this in its completed-scan transaction. A counter, rather
/// than event_seq, distinguishes two scans with no intervening reference event.
#[allow(dead_code)] // The sweep calls this shared completion boundary.
pub(crate) fn scan_completed<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    let next = scan_number(rows)?.checked_add(1).ok_or_else(corrupt)?;
    arm(rows, now)?;
    exec(
        rows,
        "UPDATE v2_tasks SET cursor=? WHERE kind=? AND task_key=''",
        &[SqlParam::Text(next.to_string()), SqlParam::Integer(TASK)],
    )
}

#[derive(Deserialize)]
struct Meta {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: u64,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    published_at: u64,
    state: u8,
    quarantined_at: Option<u64>,
    set_version: u32,
}
#[derive(Deserialize)]
struct PinMeta {
    #[serde(with = "serde_bytes")]
    pin_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: u64,
    expires_at: u64,
}
fn generations<B: SqlBackend>(rows: &SqlRows<B>) -> R<Vec<Meta>> {
    let mut all = vec![];
    let mut cursor: Option<(Vec<u8>, u64)> = None;
    loop {
        let (predicate, args) = if let Some((device, rank)) = &cursor {
            (
                "WHERE device>? OR (device=? AND rank<?)",
                vec![blob(device), blob(device), number(*rank)?],
            )
        } else {
            ("", vec![])
        };
        let page=query::<_,Meta>(rows,&format!("SELECT device,rank,manifest_id,published_at,state,quarantined_at,set_version FROM v3_generations {predicate} ORDER BY device,rank DESC LIMIT {PAGE}"),&args)?;
        let complete = page.len() < PAGE;
        if let Some(last) = page.last() {
            cursor = Some((last.device.clone(), last.rank));
        }
        all.extend(page);
        if complete {
            return Ok(all);
        }
    }
}
fn transition<B: SqlBackend>(rows: &SqlRows<B>, g: &Meta, state: u8, at: Option<u64>) -> R<()> {
    exec(
        rows,
        "UPDATE v3_generations SET state=?,quarantined_at=? WHERE device=? AND rank=?",
        &[
            SqlParam::Integer(i64::from(state)),
            at.map(number).transpose()?.unwrap_or(SqlParam::Null),
            blob(&g.device),
            number(g.rank)?,
        ],
    )
}
fn retention<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    let store = super::store::SqlStore::new(rows).map_err(core_error)?;
    let policy = rows.registers()?;
    let pins = query::<_, PinMeta>(
        rows,
        "SELECT pin_id,device,rank,expires_at FROM v2_pins WHERE length(scope)>0",
        &[],
    )?;
    for pin in &pins {
        if pin.expires_at <= now {
            delete_pin(
                rows,
                pin.pin_id.as_slice().try_into().map_err(|_| corrupt())?,
            )?;
        }
    }
    let scan = scan_number(rows)?;
    let mut ranks = BTreeMap::<Id, Vec<u64>>::new();
    let generations = generations(rows)?;
    for g in &generations {
        if g.state == 0 {
            ranks
                .entry(g.device.as_slice().try_into().map_err(|_| corrupt())?)
                .or_default()
                .push(g.rank);
        }
    }
    // Reservations are bounded by their expiry, not by retained historical batches.
    #[derive(Deserialize)]
    struct ReservationId {
        #[serde(with = "serde_bytes")]
        pub_id: Vec<u8>,
    }
    let mut sources = BTreeSet::new();
    let mut cursor = Vec::new();
    loop {
        let page=query::<_,ReservationId>(rows,&format!("SELECT pub_id FROM v3_reservations WHERE state=0 AND pub_id>? ORDER BY pub_id LIMIT {PAGE}"),&[blob(&cursor)])?;
        let complete = page.len() < PAGE;
        for r in page {
            cursor = r.pub_id;
            let id: Id = cursor.as_slice().try_into().map_err(|_| corrupt())?;
            sources.extend(
                store
                    .reservation(id)
                    .map_err(core_error)?
                    .ok_or_else(corrupt)?
                    .sources,
            );
        }
        if complete {
            break;
        }
    }
    for g in &generations {
        let device: Id = g.device.as_slice().try_into().map_err(|_| corrupt())?;
        let key = GenerationKey {
            device,
            rank: g.rank,
        };
        let pinned = pins
            .iter()
            .any(|p| p.device == g.device && p.rank == g.rank && p.expires_at > now);
        let head = store
            .head(device)
            .map_err(core_error)?
            .is_some_and(|id| id.as_slice() == g.manifest_id);
        match g.state {
            0 if policy.retention_keep_generations > 0 && !head && !sources.contains(&key) => {
                let retained = &ranks[&device];
                let count =
                    usize::try_from(policy.retention_keep_generations).unwrap_or(usize::MAX);
                let floor = retained.get(count.saturating_sub(1)).copied().unwrap_or(0);
                let age_ok = policy.retention_keep_days.is_none_or(|days| {
                    now >= u64::from(days) * DAY && g.published_at <= now - u64::from(days) * DAY
                });
                if g.rank < floor && age_ok {
                    transition(rows, g, 1, Some(now))?;
                }
            }
            1 if !pinned
                && !head
                && now
                    >= g.quarantined_at
                        .ok_or_else(corrupt)?
                        .saturating_add(GRACE_MS) =>
            {
                transition(rows, g, 2, None)?
            }
            2 if !pinned
                && !head
                && !floors(rows, device)?
                    .values()
                    .any(|f| f.captured == g.rank && f.released != f.captured) =>
            {
                transition(rows, g, 3, Some(scan))?;
            }
            _ => {}
        }
    }
    let expiry = pins
        .iter()
        .filter(|p| p.expires_at > now)
        .map(|p| p.expires_at)
        .min()
        .unwrap_or(u64::MAX);
    exec(
        rows,
        "UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=''",
        &[
            number(now.saturating_add(HOUR).min(expiry))?,
            SqlParam::Integer(TASK),
        ],
    )
}

// A scope column starts with 0xfe, mode (0 full, 1 floor sections), u32 entry
// count, sorted 16-byte pseudonyms, then the core materialized-pin descriptor.
// SqlStore::encode_record defines that descriptor: it addresses the immutable
// Pin record containing the exact sorted object ids protected at admission.
// Counts are little-endian. The descriptor is immutable on renewal.
pub(crate) fn scope_payload(bytes: &[u8]) -> std::result::Result<&[u8], Refusal> {
    if bytes.first() != Some(&0xfe) {
        return Ok(bytes);
    }
    if bytes.len() < 6 || bytes[1] > 1 {
        return Err(Refusal::SetCorrupt);
    }
    let count =
        u32::from_le_bytes(bytes[2..6].try_into().map_err(|_| Refusal::SetCorrupt)?) as usize;
    let end = 6usize
        .checked_add(count.checked_mul(16).ok_or(Refusal::SetCorrupt)?)
        .ok_or(Refusal::SetCorrupt)?;
    bytes
        .get(end..)
        .filter(|b| !b.is_empty())
        .ok_or(Refusal::SetCorrupt)
}
fn wrap_scope(payload: &[u8], generation: &Generation) -> Vec<u8> {
    let floor_only = generation.state == GenerationState::Retired;
    let entries = if floor_only {
        generation.floors.iter().copied().collect::<Vec<_>>()
    } else {
        vec![]
    };
    let mut out = vec![0xfe, u8::from(floor_only)];
    out.extend((entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend(entry);
    }
    out.extend(payload);
    out
}
#[derive(Deserialize)]
struct ScopeRow {
    #[serde(with = "serde_bytes")]
    scope: Vec<u8>,
}
fn pin_scope_row<B: SqlBackend>(rows: &SqlRows<B>, id: Id) -> R<Vec<u8>> {
    query::<_, ScopeRow>(
        rows,
        "SELECT scope FROM v2_pins WHERE pin_id=?",
        &[blob(id)],
    )?
    .pop()
    .map(|r| r.scope)
    .ok_or_else(|| RowsError::NotFound("pin".into()))
}
fn pin_effects<B: SqlBackend>(
    rows: &SqlRows<B>,
    request: crate::account_do::routes_v2::restore_routes::RestoreRequest,
) -> R<()> {
    use crate::account_do::routes_v2::restore_routes::{
        pin_deadline, RestoreRequest, MAX_ACCOUNT_PINS,
    };
    let now = rows.request_time();
    let store = super::store::SqlStore::new(rows).map_err(core_error)?;
    match request {
        RestoreRequest::Set {
            pin_id,
            device,
            rank,
            expires_at,
        } => {
            pin_deadline(now, expires_at)?;
            number(rank)?;
            let existing = rows.pin(&pin_id)?;
            if existing
                .as_ref()
                .is_some_and(|p| p.device != device || p.rank != rank)
            {
                return Err(RowsError::Conflict("pin_bound_differently".into()));
            }
            if existing.as_ref().is_none_or(|p| p.expires_at <= now)
                && rows.pin_count()? >= MAX_ACCOUNT_PINS
            {
                return Err(RowsError::Conflict("pin_count_limit".into()));
            }
            if existing.as_ref().is_some_and(|pin| pin.expires_at > now) {
                // A live pin already protects its exact object ids from deletion
                // (C3 in the contributor enumeration), so no deletion batch may
                // claim them. Repeating a set renews that existing reference;
                // it does not recompute moving floors or admit a new scope.
                return set_pin_expiry(rows, &store, pin_id, expires_at);
            }
            let key = GenerationKey { device, rank };
            let generation = store
                .generation(key)
                .map_err(core_error)?
                .ok_or_else(|| core_error(Refusal::GenerationNotRestorable))?;
            let effects =
                decide::pin_set(&store, pin_id, key, expires_at, now).map_err(core_error)?;
            store.apply(&effects).map_err(core_error)?;
            let payload = pin_scope_row(rows, pin_id)?;
            exec(
                rows,
                "UPDATE v2_pins SET created_at=?,scope=? WHERE pin_id=?",
                &[
                    number(now)?,
                    blob(wrap_scope(&payload, &generation)),
                    blob(pin_id),
                ],
            )?;
            let seq = store.registers().map_err(core_error)?.event_seq;
            exec(
                rows,
                "UPDATE v3_pin_events SET pin_id=?,device=?,rank=? WHERE event_seq=?",
                &[blob(pin_id), blob(device), number(rank)?, number(seq)?],
            )?;
            if existing.is_none() {
                crate::account_do::rows_sql::usage_rows::product::record(
                    rows,
                    crate::account_do::rows_sql::metering::UsageResource::RestoreOps,
                    1,
                    now,
                )?;
            }
            arm(rows, expires_at)?;
        }
        RestoreRequest::Renew { pin_id, expires_at } => {
            pin_deadline(now, expires_at)?;
            let pin = store
                .pins()
                .map_err(core_error)?
                .into_iter()
                .find(|p| p.pin_id == pin_id)
                .ok_or_else(|| RowsError::NotFound("pin".into()))?;
            if pin.expires_at <= now {
                return Err(RowsError::Conflict("pin_expired_renew_refused".into()));
            }
            if expires_at <= pin.expires_at {
                return Err(RowsError::Conflict("pin_expiry_not_advanced".into()));
            }
            set_pin_expiry(rows, &store, pin_id, expires_at)?;
        }
        RestoreRequest::Release { pin_id } => {
            pin_scope_row(rows, pin_id)?;
            delete_pin(rows, pin_id)?;
            arm(rows, now)?;
        }
    }
    Ok(())
}
fn set_pin_expiry<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &super::store::SqlStore<'_, B>,
    pin_id: Id,
    expires_at: u64,
) -> R<()> {
    let old = pin_scope_row(rows, pin_id)?;
    let mut pin = store
        .pins()
        .map_err(core_error)?
        .into_iter()
        .find(|p| p.pin_id == pin_id)
        .ok_or_else(|| RowsError::NotFound("pin".into()))?;
    pin.expires_at = expires_at;
    store
        .apply(&[engram_core::cloud::v3::store::Effect::Pin(pin)])
        .map_err(core_error)?;
    let payload = pin_scope_row(rows, pin_id)?;
    let prefix = old.len() - scope_payload(&old).map_err(core_error)?.len();
    let mut wrapped = old[..prefix].to_vec();
    wrapped.extend(payload);
    exec(
        rows,
        "UPDATE v2_pins SET scope=? WHERE pin_id=?",
        &[blob(wrapped), blob(pin_id)],
    )?;
    arm(rows, expires_at)
}
fn delete_pin<B: SqlBackend>(rows: &SqlRows<B>, pin_id: Id) -> R<()> {
    super::set_store::SetStore::prepared(rows)
        .delete_set(OwnerKey {
            kind: 132,
            id: pin_id,
            version: 0,
        })
        .map_err(core_error)?;
    exec(rows, "DELETE FROM v2_pins WHERE pin_id=?", &[blob(pin_id)])
}

pub(crate) fn generation_dispatch<B: SqlBackend>(
    req: &Request,
    rows: &SqlRows<B>,
) -> Option<Result<Response>> {
    if !req.path().ends_with("/generations") {
        return None;
    }
    match ready(rows) {
        Ok(true) => Some(generation_response(req, rows)),
        Ok(false) => None,
        Err(error) => Some(row_response(error)),
    }
}
fn generation_response<B: SqlBackend>(req: &Request, rows: &SqlRows<B>) -> Result<Response> {
    use crate::account_do::rows_sql::{
        decode_generation_cursor, generation_key_cursor, GENERATIONS_PAGE_ROWS,
    };
    let mut params = BTreeMap::new();
    for (key, value) in req.url()?.query_pairs() {
        if !matches!(key.as_ref(), "device" | "rank" | "after") {
            return Response::error("invalid_generations_query", 400);
        }
        if params
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return Response::error("duplicate_query_parameter", 400);
        }
    }
    let result = (|| -> R<serde_json::Value> {
        let store = super::store::SqlStore::new(rows).map_err(core_error)?;
        if params.contains_key("device") || params.contains_key("rank") {
            let device = crate::decode_hex::<16>(
                params
                    .get("device")
                    .ok_or_else(|| RowsError::InvalidInput("device_and_rank_required".into()))?,
            )
            .ok_or_else(|| RowsError::InvalidInput("invalid_device".into()))?;
            let rank = params
                .get("rank")
                .ok_or_else(|| RowsError::InvalidInput("device_and_rank_required".into()))?
                .parse::<u64>()
                .map_err(|_| RowsError::InvalidInput("invalid_rank".into()))?;
            number(rank)?;
            let g = store
                .generation(GenerationKey { device, rank })
                .map_err(core_error)?
                .ok_or_else(|| RowsError::NotFound("generation_not_found".into()))?;
            let after = params
                .get("after")
                .map(|s| {
                    crate::decode_hex::<16>(s)
                        .ok_or_else(|| RowsError::InvalidInput("invalid_cursor".into()))
                })
                .transpose()?;
            let metadata = mirrors(rows, device)?
                .remove(&rank)
                .ok_or_else(|| core_error(Refusal::GenerationNotRestorable))?;
            let entries = metadata
                .entries
                .keys()
                .filter(|entry| after.is_none_or(|a| **entry > a))
                .take(GENERATIONS_PAGE_ROWS)
                .copied()
                .collect::<Vec<_>>();
            let next = (entries.len() == GENERATIONS_PAGE_ROWS)
                .then(|| crate::hex(entries.last().unwrap()));
            let state = match g.state {
                GenerationState::Retained => "retained",
                GenerationState::Quarantined(_) => "quarantined",
                GenerationState::Retired | GenerationState::Removing => "retired",
            };
            return Ok(
                serde_json::json!({"rows":entries.iter().map(|entry|serde_json::json!({"entry_pseudonym":crate::hex(entry),"disposition":metadata.entries[entry],"state":if g.floors.contains(entry) {"retained"}else{state}})).collect::<Vec<_>>(),"next":next}),
            );
        }
        #[derive(Deserialize)]
        struct ListRow {
            #[serde(with = "serde_bytes")]
            device: Vec<u8>,
            rank: u64,
            #[serde(with = "serde_bytes")]
            manifest_id: Vec<u8>,
            commit_hash: Option<serde_bytes::ByteBuf>,
            published_at: u64,
            state: u8,
        }
        let mut args = vec![];
        let predicate = if let Some(after) = params.get("after") {
            let (device, rank) = decode_generation_cursor(after)?;
            args.extend([blob(device), number(rank)?]);
            "WHERE (device,rank)>(?,?)"
        } else {
            ""
        };
        let page=query::<_,ListRow>(rows,&format!("SELECT device,rank,manifest_id,commit_hash,published_at,state FROM v3_generations {predicate} ORDER BY device,rank LIMIT {GENERATIONS_PAGE_ROWS}"),&args)?;
        let next = if page.len() == GENERATIONS_PAGE_ROWS {
            let last = page.last().unwrap();
            Some(generation_key_cursor(
                &last.device.as_slice().try_into().map_err(|_| corrupt())?,
                last.rank,
            ))
        } else {
            None
        };
        let mut values = vec![];
        for row in page {
            let state = match row.state {
                0 => "retained",
                1 => "quarantined",
                2 => "retired",
                3 => "removing",
                _ => return Err(corrupt()),
            };
            values.push(serde_json::json!({"device":crate::hex(&row.device),"rank":row.rank,"manifest_id":crate::hex(&row.manifest_id),"commit_hash":crate::hex(row.commit_hash.as_ref().ok_or_else(corrupt)?.as_slice()),"state":state,"captured_at":row.published_at}));
        }
        Ok(serde_json::json!({"rows":values,"next":next}))
    })();
    match result {
        Ok(value) => Response::from_json(&value),
        Err(error) => row_response(error),
    }
}

pub(crate) async fn handle<B: SqlBackend + 'static>(
    route: Route,
    req: &mut Request,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> Result<Response> {
    if !ready(rows).map_err(|e| worker::Error::RustError(e.to_string()))? {
        return if route == Route::Generations {
            crate::account_do::routes_v2::read_routes::dispatch(req, rows)
                .unwrap_or_else(|| Response::error("not found", 404))
        } else {
            Box::pin(crate::account_do::routes_v2::restore_routes::dispatch(
                req, rows, account,
            ))
            .await
            .unwrap_or_else(|| Response::error("not found", 404))
        };
    }
    if route == Route::Generations {
        return generation_response(req, rows);
    }
    let request = match req
        .json::<crate::account_do::routes_v2::restore_routes::RestoreRequest>()
        .await
    {
        Ok(r) => r,
        Err(_) => return crate::typed_error(400, "malformed_restore_request"),
    };
    let Some(caller) = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|s| crate::decode_hex::<16>(&s))
    else {
        return crate::typed_error(403, "device_token_required");
    };
    let outcome = account
        .in_ownership_transaction(rows, move |page| {
            if !page.roster()?.devices.contains(&caller) {
                return Err(RowsError::Conflict("device_not_enrolled".into()));
            }
            pin_effects(page, request)
        })
        .await;
    match outcome {
        Ok(()) => Response::from_json(&serde_json::json!({"applied":true})),
        Err(error) => row_response(error),
    }
}

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    task: super::routes::AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    if !ready(rows).map_err(|e| worker::Error::RustError(e.to_string()))? {
        return Response::ok("legacy retention unchanged");
    }
    let result = rows.atomic(|| {
        if task == super::routes::AlarmTask::PinSweep {
            let store = super::store::SqlStore::new(rows).map_err(core_error)?;
            for p in store.pins().map_err(core_error)? {
                if p.expires_at <= now {
                    delete_pin(rows, p.pin_id)?;
                    arm(rows, now)?;
                }
            }
        }
        if due_task(rows, now)?.is_some() {
            retention(rows, now)?;
        }
        Ok(())
    });
    if let Err(error) = result {
        return row_response(error);
    }
    if let Err(error) = remove_generations(rows, account).await {
        return row_response(error);
    }
    Response::ok("retention complete")
}

fn row_response(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code) => crate::typed_error(409, &code),
        RowsError::InvalidInput(code) => crate::typed_error(400, &code),
        RowsError::NotFound(code) => crate::typed_error(404, &code),
        error => crate::internal_error("v3_retention", &error),
    }
}

async fn remove_generations<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
) -> R<()> {
    let incarnation = rows.registers()?.account_incarnation;
    let scan = scan_number(rows)?;
    let store = super::store::SqlStore::new(rows).map_err(core_error)?;
    let watermark = store.registers().map_err(core_error)?.watermark;
    #[derive(Deserialize)]
    struct Count {
        count: u64,
    }
    for g in generations(rows)?.into_iter().filter(|g| g.state == 3) {
        if scan <= g.quarantined_at.ok_or_else(corrupt)? {
            continue;
        }
        let pending=query::<_,Count>(rows,"SELECT COUNT(*) AS count FROM v3_pin_events WHERE event_seq>? AND ((device=? AND rank=?) OR device IS NULL OR rank IS NULL)",&[number(watermark)?,blob(&g.device),number(g.rank)?])?;
        if pending[0].count > 0 {
            continue;
        }
        let device: Id = g.device.as_slice().try_into().map_err(|_| corrupt())?;
        let Some(key) = mirrors(rows, device)?.get(&g.rank).map(|m| m.key.clone()) else {
            worker::console_error!(
                "generation removal refused: missing mirror key for rank {}",
                g.rank
            );
            continue;
        };
        account
            .env
            .bucket("ENGRAM_OBJECTS")
            .map_err(|e| RowsError::Storage(e.to_string()))?
            .delete(&key)
            .await
            .map_err(|e| RowsError::Storage(e.to_string()))?;
        #[cfg(feature = "test-hooks")]
        super::hooks::after_await(account, super::hooks::CrashPoint::R2Delete)
            .map_err(|e| RowsError::Storage(e.to_string()))?;
        rows.atomic(|| {
            if rows.registers()?.account_incarnation != incarnation {
                return Ok(());
            }
            let sets = super::set_store::SetStore::prepared(rows);
            sets.delete_set(OwnerKey::generation(device, g.rank, g.set_version))
                .map_err(core_error)?;
            let mut payload = OwnerKey::generation(device, g.rank, 0);
            payload.kind |= 128;
            sets.delete_set(payload).map_err(core_error)?;
            exec(
                rows,
                "DELETE FROM v3_generations WHERE device=? AND rank=? AND state=3",
                &[blob(device), number(g.rank)?],
            )?;
            let mut keys = mirrors(rows, device)?;
            keys.remove(&g.rank);
            write_floor_state(rows, device, &floors(rows, device)?, &keys)
        })?;
    }
    Ok(())
}

#[cfg(feature = "test-hooks")]
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Fixture {
    Seed {
        device: Id,
        rank: u64,
        manifest: Id,
        full: Vec<Id>,
        generation_section: Vec<Id>,
        sections: Vec<(Id, Vec<Id>)>,
        state: u8,
        at: Option<u64>,
        published_at: u64,
        head: bool,
        captured: Vec<Id>,
    },
    Policy {
        keep: u64,
        days: Option<u32>,
    },
    Floors {
        device: Id,
        rank: u64,
        entries: Vec<(Id, u8)>,
    },
    Release {
        device: Id,
        rank: u64,
        entry: Id,
    },
    Source {
        device: Id,
        rank: u64,
        open: bool,
    },
    Deletion {
        id: Id,
        state: u8,
    },
    Scan {
        watermark: u64,
    },
    Arm,
    Inspect,
    ForgetMirror {
        device: Id,
        rank: u64,
    },
    Mirror {
        key: String,
    },
    RowFailure {
        enabled: bool,
    },
    TransitionGuard,
    TransitionAudit,
    MetadataPages {
        device: Id,
    },
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn fixture<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    path: &str,
    data: serde_json::Value,
) -> Result<Response> {
    let command = serde_json::from_value::<Fixture>(data)
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
    let store =
        super::store::SqlStore::new(rows).map_err(|e| worker::Error::RustError(e.code().into()))?;
    let account_name = path
        .split('/')
        .nth(2)
        .ok_or_else(|| worker::Error::RustError("account path missing".into()))?;
    if let Fixture::Mirror { key } = &command {
        return Response::from_json(
            &serde_json::json!({"exists":account.env.bucket("ENGRAM_OBJECTS")?.head(key).await?.is_some()}),
        );
    }
    if let Fixture::TransitionAudit = &command {
        #[derive(Deserialize, serde::Serialize)]
        struct Audit {
            old: u8,
            new: u8,
        }
        let audit = query::<_, Audit>(
            rows,
            "SELECT old,new FROM c1_transition_audit ORDER BY seq",
            &[],
        )
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
        return Response::from_json(&audit);
    }
    let result = (|| -> R<Option<String>> {
        use engram_core::cloud::v3::store::Effect as V3;
        match command {
            Fixture::Seed {
                device,
                rank,
                manifest,
                full,
                generation_section,
                sections,
                state,
                at,
                published_at,
                head,
                captured,
            } => {
                exec(rows, "UPDATE v2_registers SET v3_ready=1 WHERE id=1", &[])?;
                let generation = Generation {
                    key: GenerationKey { device, rank },
                    state: match state {
                        0 => GenerationState::Retained,
                        1 => GenerationState::Quarantined(at.unwrap_or(rows.request_time())),
                        2 => GenerationState::Retired,
                        3 => GenerationState::Removing,
                        _ => return Err(corrupt()),
                    },
                    manifest,
                    full,
                    generation_section,
                    sections: sections.into_iter().collect(),
                    floors: BTreeSet::new(),
                };
                store
                    .apply(&[V3::Generation(generation)])
                    .map_err(core_error)?;
                exec(rows,"UPDATE v3_generations SET published_at=?,commit_hash=? WHERE device=? AND rank=?",&[number(published_at)?,blob([rank as u8;32]),blob(device),number(rank)?])?;
                if state == 3 {
                    exec(
                        rows,
                        "UPDATE v3_generations SET quarantined_at=? WHERE device=? AND rank=?",
                        &[number(at.unwrap_or(0))?, blob(device), number(rank)?],
                    )?;
                }
                if head {
                    store
                        .apply(&[V3::Head(device, manifest)])
                        .map_err(core_error)?;
                }
                let entries = store
                    .generation(GenerationKey { device, rank })
                    .map_err(core_error)?
                    .ok_or_else(corrupt)?
                    .sections
                    .keys()
                    .map(|entry| (*entry, if captured.contains(entry) { 0 } else { 1 }))
                    .collect::<Vec<_>>();
                record_commit_floors(rows, account_name, device, rank, manifest, &entries)?;
                return Ok(mirrors(rows, device)?.get(&rank).map(|m| m.key.clone()));
            }
            Fixture::Policy { keep, days } => {
                let effects = lifecycle(
                    rows,
                    &engram_core::control::LifecycleAct::RetentionPolicySet {
                        keep_generations: keep,
                        keep_days: days,
                    },
                )?;
                let mut page = rows.fork();
                page.apply(&effects)?;
            }
            Fixture::Floors {
                device,
                rank,
                entries,
            } => {
                record_commit_floors(rows, account_name, device, rank, [rank as u8; 16], &entries)?
            }
            Fixture::Release {
                device,
                rank,
                entry,
            } => {
                let effects = lifecycle(
                    rows,
                    &engram_core::control::LifecycleAct::ReleaseEntryFloors {
                        floors: vec![engram_core::control::EntryFloor {
                            device,
                            rank,
                            entry,
                        }],
                    },
                )?;
                let mut page = rows.fork();
                page.apply(&effects)?;
            }
            Fixture::Source { device, rank, open } => store
                .apply(&[V3::Reservation(Reservation {
                    pub_id: [99; 16],
                    device,
                    state: if open {
                        ReservationState::Open
                    } else {
                        ReservationState::Committed
                    },
                    unspent: 0,
                    expires_at: rows.request_time() + DAY,
                    sources: vec![GenerationKey { device, rank }],
                })])
                .map_err(core_error)?,
            Fixture::Deletion { id, state } => store
                .apply(&[V3::Deletion(Deletion {
                    batch_id: [98; 16],
                    state: match state {
                        0 => DeleteState::Claimed,
                        1 => DeleteState::IntentWritten,
                        _ => DeleteState::Deleted,
                    },
                    members: vec![Candidate {
                        object: Object {
                            id,
                            wire_len: 1,
                            uploaded_at: 0,
                        },
                        first_seen: 0,
                        uncharged: false,
                        abandoned: false,
                    }],
                    decremented: false,
                    deleted_at: None,
                })])
                .map_err(core_error)?,
            Fixture::Scan { watermark } => {
                let mut registers = store.registers().map_err(core_error)?;
                registers.watermark = watermark;
                store
                    .apply(&[V3::Registers(registers)])
                    .map_err(core_error)?;
                scan_completed(rows, rows.request_time())?;
            }
            Fixture::Arm => arm(rows, rows.request_time())?,
            Fixture::ForgetMirror { device, rank } => {
                let mut keys = mirrors(rows, device)?;
                keys.remove(&rank);
                write_floor_state(rows, device, &floors(rows, device)?, &keys)?;
            }
            Fixture::RowFailure { enabled } => exec(
                rows,
                if enabled {
                    "CREATE TRIGGER c1_fail_row BEFORE DELETE ON v3_generations BEGIN SELECT RAISE(ABORT,'injected generation row failure'); END"
                } else {
                    "DROP TRIGGER c1_fail_row"
                },
                &[],
            )?,
            Fixture::Mirror { .. } => unreachable!(),
            Fixture::TransitionGuard => {
                exec(
                    rows,
                    "UPDATE v2_registers SET used_bytes=42 WHERE id=1",
                    &[],
                )?;
                for sql in ["CREATE TABLE c1_transition_audit(seq INTEGER PRIMARY KEY,old INTEGER,new INTEGER)","CREATE TRIGGER c1_gen_transition AFTER UPDATE OF state ON v3_generations BEGIN INSERT INTO c1_transition_audit(old,new) VALUES(old.state,new.state); END","CREATE TRIGGER c1_no_set_insert BEFORE INSERT ON v3_set_chunks BEGIN SELECT RAISE(ABORT,'retention rewrote set chunks'); END","CREATE TRIGGER c1_no_set_update BEFORE UPDATE ON v3_set_chunks BEGIN SELECT RAISE(ABORT,'retention rewrote set chunks'); END","CREATE TRIGGER c1_no_set_delete BEFORE DELETE ON v3_set_chunks BEGIN SELECT RAISE(ABORT,'retention rewrote set chunks'); END"] {exec(rows,sql,&[])?;}
            }
            Fixture::TransitionAudit => unreachable!(),
            Fixture::MetadataPages { device } => {
                exec(rows, "UPDATE v2_registers SET v3_ready=1 WHERE id=1", &[])?;
                let mut effects = vec![];
                for rank in 1u64..=257 {
                    let mut id = [0; 16];
                    id[8..].copy_from_slice(&rank.to_be_bytes());
                    effects.push(V3::Generation(Generation {
                        key: GenerationKey { device, rank },
                        state: GenerationState::Retained,
                        manifest: id,
                        full: vec![id],
                        generation_section: vec![id],
                        sections: BTreeMap::new(),
                        floors: BTreeSet::new(),
                    }));
                    effects.push(V3::Reservation(Reservation {
                        pub_id: id,
                        device,
                        state: ReservationState::Open,
                        unspent: 0,
                        expires_at: rows.request_time() + DAY,
                        sources: vec![GenerationKey {
                            device,
                            rank: if rank == 257 { 3 } else { 2 },
                        }],
                    }));
                    if rank == 257 {
                        effects.push(V3::Head(device, id));
                    }
                }
                store.apply(&effects).map_err(core_error)?;
            }
            Fixture::Inspect => {}
        }
        Ok(None)
    })();
    match result {
        Err(error) => return row_response(error),
        Ok(Some(key)) => {
            account
                .env
                .bucket("ENGRAM_OBJECTS")?
                .put(&key, vec![1u8])
                .execute()
                .await?;
        }
        Ok(None) => {}
    }
    let result = (|| -> R<serde_json::Value> {
        #[derive(Deserialize)]
        struct Count {
            count: u64,
        }
        let generations=generations(rows)?.into_iter().map(|g|serde_json::json!({"device":g.device,"rank":g.rank,"state":g.state,"at":g.quarantined_at})).collect::<Vec<_>>();
        let pins=store.pins().map_err(core_error)?.into_iter().map(|p|{
            let wrapped=pin_scope_row(rows,p.pin_id)?;
            let prefix=wrapped.len()-scope_payload(&wrapped).map_err(core_error)?.len();
            Ok(serde_json::json!({"id":p.pin_id,"scope":p.scope,"expires_at":p.expires_at,"scope_record":crate::hex(&wrapped[..prefix])}))
        }).collect::<R<Vec<_>>>()?;
        let chunks =
            query::<_, Count>(rows, "SELECT COUNT(*) AS count FROM v3_set_chunks", &[])?[0].count;
        let events = store
            .pin_events()
            .map_err(core_error)?
            .into_iter()
            .map(|e| serde_json::json!({"seq":e.seq,"scope":e.scope}))
            .collect::<Vec<_>>();
        Ok(
            serde_json::json!({"now":rows.request_time(),"generations":generations,"pins":pins,"events":events,"chunks":chunks,"used_bytes":store.registers().map_err(core_error)?.used_bytes,"scan":scan_number(rows)?}),
        )
    })();
    match result {
        Ok(value) => Response::from_json(&value),
        Err(error) => row_response(error),
    }
}

/// Apply signed retention actions here. The caller verifies the signature and
/// control head before asking for these effects.
pub(crate) fn lifecycle(
    rows: &impl crate::account_do::rows_sql::AccountRows,
    act: &engram_core::control::LifecycleAct,
) -> crate::account_do::rows_sql::R<Vec<crate::account_do::rows_sql::Effect>> {
    use crate::account_do::rows_sql::{Effect, FloorRelease, RowsError, TaskKind, TaskRow};
    use engram_core::control::LifecycleAct;
    match act {
        LifecycleAct::RetentionPolicySet {
            keep_generations,
            keep_days,
        } => {
            if *keep_generations == 0 {
                return Err(RowsError::Conflict("keep_generations_zero".into()));
            }
            if *keep_days == Some(0) {
                return Err(RowsError::Conflict("keep_days_zero".into()));
            }
            let mut registers = rows.registers()?;
            registers.retention_keep_generations = *keep_generations;
            registers.retention_keep_days = *keep_days;
            Ok(vec![
                Effect::UpdateRegisters(registers),
                Effect::SetTask(TaskRow {
                    kind: TaskKind::Demotion,
                    cursor: None,
                    deadline: rows.request_time(),
                }),
            ])
        }
        LifecycleAct::ReleaseEntryFloors { floors } => Ok(floors
            .iter()
            .map(|floor| Effect::SetFloorRelease {
                dev: floor.device,
                entry: floor.entry,
                release: FloorRelease {
                    rank: floor.rank,
                    at: rows.request_time(),
                },
            })
            .collect()),
        _ => Err(RowsError::InvalidInput("lifecycle_record_expected".into())),
    }
}
