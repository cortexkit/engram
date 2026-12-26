use super::routes::Route;
use crate::account_do::{
    rows_sql::{AccountRows, Effect, RowsError, SqlBackend, SqlParam, SqlRows, R},
    EngramAccountDo,
};
use engram_core::cloud::v3::{decide, idset::OwnerKey, refusal::Refusal, store::*, Id};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use worker::{Request, Response, Result};

mod alarm_pages;
mod delete_generations;
mod entry_floors;
pub(super) use alarm_pages::pin_page;
#[cfg(feature = "test-hooks")]
use alarm_pages::scan_number;
pub(crate) use delete_generations::DeleteGenerations;
use delete_generations::{delete_blocker, may_take_last_copies, DeleteBlocker};

const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;
pub(crate) const TASK: i64 = crate::rows_sql::task_kinds::RETENTION;
// Task ranges: retention 100, settlement 101-109, sweep 110-119, sessions 120-129.
pub(crate) const SWEEP_TASK: i64 = crate::rows_sql::task_kinds::SWEEP;
const PAGE: usize = 256;
const FLOOR_MIGRATION_PAGE: usize = 64;
const FLOOR_LOOKUP_BATCH: usize = 32;

fn number(value: u64) -> R<SqlParam> {
    crate::bounded_sql_integer(value).map_err(|code| RowsError::InvalidInput(code.into()))?;
    i64::try_from(value)
        .map(SqlParam::Integer)
        .map_err(|_| RowsError::InvalidInput("integer_out_of_range".into()))
}
fn blob(value: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(value.as_ref().to_vec())
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    let before = super::store::read_count(rows);
    let written = rows
        .counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)?;
    super::store::note_write(rows, sql, written);
    super::store::note_reads(rows, sql, before);
    Ok(())
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    args: &[SqlParam],
) -> R<Vec<T>> {
    let before = super::store::read_count(rows);
    let result = rows
        .counting()
        .query_typed::<T>(sql, args)
        .map(|v| v.into_iter().map(|v| v.into_inner()).collect())
        .map_err(RowsError::Storage);
    super::store::note_reads(rows, sql, before);
    result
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

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
struct Floor {
    captured: u64,
    released: u64,
}
type Floors = BTreeMap<Id, Floor>;

// v3_floors.floors is version 1: u32 version, u32 count, followed by
// sorted (16-byte entry pseudonym, u64 captured_rank, u64 released_rank).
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
    if bytes.len() != end {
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
fn legacy_floors<B: SqlBackend>(rows: &SqlRows<B>, device: Id) -> R<Floors> {
    query::<_, FloorRow>(
        rows,
        "SELECT floors FROM v3_floors WHERE device=?",
        &[blob(device)],
    )?
    .pop()
    .map(|r| decode_floors(&r.floors))
    .unwrap_or_else(|| Ok(Floors::new()))
}
fn write_legacy_floors<B: SqlBackend>(rows: &SqlRows<B>, device: Id, floors: &Floors) -> R<()> {
    let bytes = if floors.is_empty() {
        vec![]
    } else {
        encode_floors(floors)
    };
    exec(
        rows,
        "UPDATE v3_floors SET floors=? WHERE device=?",
        &[blob(bytes), blob(device)],
    )
}

#[derive(Deserialize)]
struct EntryFloorRow {
    entry: serde_bytes::ByteBuf,
    captured: u64,
    released: u64,
}
impl EntryFloorRow {
    fn decode(self) -> R<(Id, Floor)> {
        Ok((
            self.entry.as_ref().try_into().map_err(|_| corrupt())?,
            Floor {
                captured: self.captured,
                released: self.released,
            },
        ))
    }
}

fn named_floor_rows<B: SqlBackend>(rows: &SqlRows<B>, device: Id, entries: &[Id]) -> R<Floors> {
    let mut found = Floors::new();
    for batch in entries.chunks(FLOOR_LOOKUP_BATCH) {
        let slots = std::iter::repeat_n("?", batch.len())
            .collect::<Vec<_>>()
            .join(",");
        let params = std::iter::once(blob(device))
            .chain(batch.iter().map(blob))
            .collect::<Vec<_>>();
        for row in query::<_, EntryFloorRow>(rows, &format!(
            "SELECT entry,rank AS captured,released FROM v3_entry_floors WHERE device=? AND entry IN ({slots})"
        ), &params)? {
            let (entry, floor) = row.decode()?;
            found.insert(entry, floor);
        }
    }
    Ok(found)
}

fn named_floors<B: SqlBackend>(rows: &SqlRows<B>, device: Id, entries: &[Id]) -> R<Floors> {
    let mut found = named_floor_rows(rows, device, entries)?;
    if found.len() != entries.len() {
        let legacy = legacy_floors(rows, device)?;
        for entry in entries {
            if let Some(floor) = legacy.get(entry) {
                found.entry(*entry).or_insert(*floor);
            }
        }
    }
    Ok(found)
}

fn put_floor<B: SqlBackend>(rows: &SqlRows<B>, device: Id, entry: Id, floor: Floor) -> R<()> {
    exec(rows, "INSERT INTO v3_entry_floors(device,entry,rank,released) VALUES(?,?,?,?) ON CONFLICT(device,entry) DO UPDATE SET rank=excluded.rank,released=excluded.released",
        &[blob(device), blob(entry), number(floor.captured)?, number(floor.released)?])
}

fn ensure_floor_device<B: SqlBackend>(rows: &SqlRows<B>, device: Id) -> R<()> {
    exec(
        rows,
        "INSERT INTO v3_floors(device) VALUES(?) ON CONFLICT(device) DO NOTHING",
        &[blob(device)],
    )
}

fn rank_floor_rows<B: SqlBackend>(rows: &SqlRows<B>, device: Id, rank: u64) -> R<BTreeSet<Id>> {
    let mut found = BTreeSet::new();
    let mut after = blob([]);
    loop {
        let page = query::<_, EntryFloorRow>(rows,
            "SELECT entry,rank AS captured,released FROM v3_entry_floors WHERE device=? AND entry>? AND rank=? AND rank<>released ORDER BY entry LIMIT ?",
            &[blob(device), after, number(rank)?, number(PAGE as u64)?])?;
        let last = page.len() == PAGE;
        for row in page {
            found.insert(row.decode()?.0);
        }
        if !last {
            return Ok(found);
        }
        after = blob(found.last().ok_or_else(corrupt)?);
    }
}

fn legacy_rank_entries<B: SqlBackend>(rows: &SqlRows<B>, device: Id, rank: u64) -> R<Vec<Id>> {
    Ok(legacy_floors(rows, device)?
        .into_iter()
        .filter_map(|(entry, floor)| {
            (floor.captured == rank && floor.released != rank).then_some(entry)
        })
        .collect())
}

fn active_rank_entries<B: SqlBackend>(rows: &SqlRows<B>, device: Id, rank: u64) -> R<BTreeSet<Id>> {
    let mut active = rank_floor_rows(rows, device, rank)?;
    let legacy = legacy_rank_entries(rows, device, rank)?;
    // A row at another rank or marked released also masks its legacy entry.
    let overridden = named_floor_rows(rows, device, &legacy)?;
    active.extend(
        legacy
            .into_iter()
            .filter(|entry| !overridden.contains_key(entry)),
    );
    Ok(active)
}

#[derive(Deserialize)]
struct FloorMigrationCursor {
    // No row means there was never legacy data to migrate. An empty device
    // starts the scan, and NULL means a legacy backfill has finished. A real
    // device with no entry has been drained, so the next page seeks past it.
    device: Option<serde_bytes::ByteBuf>,
    entry: Option<serde_bytes::ByteBuf>,
}

fn floor_migration_cursor<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<FloorMigrationCursor>> {
    Ok(query(
        rows,
        "SELECT device,entry FROM v3_floor_migration WHERE id=1",
        &[],
    )?
    .pop())
}

fn save_floor_migration_cursor<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Option<Id>,
    entry: Option<Id>,
) -> R<()> {
    exec(rows, "INSERT INTO v3_floor_migration(id,device,entry) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET device=excluded.device,entry=excluded.entry",
        &[device.map_or(SqlParam::Null, blob), entry.map_or(SqlParam::Null, blob)])
}

pub(super) fn begin_floor_migration<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    exec(
        rows,
        "INSERT INTO v3_floor_migration(id,device,entry) VALUES(1,x'',NULL)",
        &[],
    )
}

pub(super) fn floor_migration_pending<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(floor_migration_cursor(rows)?.is_some_and(|cursor| cursor.device.is_some()))
}

fn migrate_floor_page<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    let Some(FloorMigrationCursor {
        device: Some(device),
        entry: after_entry,
    }) = floor_migration_cursor(rows)?
    else {
        return Ok(false);
    };
    if !ready(rows)? {
        return Ok(false);
    }
    rows.atomic(|| {
        #[derive(Deserialize)]
        struct DeviceFloors {
            device: serde_bytes::ByteBuf,
            floors: serde_bytes::ByteBuf,
        }
        let bound = blob(device);
        let sql = if after_entry.is_some() {
            "SELECT device,floors FROM v3_floors WHERE device=?"
        } else {
            "SELECT device,floors FROM v3_floors WHERE device>? ORDER BY device LIMIT 1"
        };
        let Some(row) = query::<_, DeviceFloors>(rows, sql, &[bound])?.pop() else {
            save_floor_migration_cursor(rows, None, None)?;
            return Ok(false);
        };
        let device = row.device.as_ref().try_into().map_err(|_| corrupt())?;
        let after: Option<Id> = after_entry.map(|entry| entry.as_ref().try_into().map_err(|_| corrupt())).transpose()?;
        let mut legacy = decode_floors(&row.floors)?;
        use std::ops::Bound::{Excluded, Unbounded};
        let entries = legacy.range((after.map_or(Unbounded, Excluded), Unbounded))
            .take(FLOOR_MIGRATION_PAGE).map(|(&entry, _)| entry).collect::<Vec<_>>();
        for &entry in &entries {
            let floor = legacy.remove(&entry).ok_or_else(corrupt)?;
            // A commit or release may already have written the newer value.
            exec(rows, "INSERT INTO v3_entry_floors(device,entry,rank,released) VALUES(?,?,?,?) ON CONFLICT(device,entry) DO NOTHING",
                &[blob(device), blob(entry), number(floor.captured)?, number(floor.released)?])?;
        }
        if !entries.is_empty() {
            write_legacy_floors(rows, device, &legacy)?;
        }
        let next = if legacy.is_empty() { None } else { entries.last().copied() };
        save_floor_migration_cursor(rows, Some(device), next)?;
        Ok(true)
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn floor_migration_skips_genesis_and_drains_legacy_blobs() {
    use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
    use engram_core::cloud::v3::store::Effect;
    use std::sync::Arc;

    let rows = SqlRows::new(CountingSql::new(
        Arc::new(crate::test_sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("floor migration".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    super::store::SqlStore::new(&rows)
        .unwrap()
        .apply(&[Effect::Registers(Default::default())])
        .unwrap();
    super::store::prepare_genesis_claim_schema(&rows).unwrap();
    exec(&rows, "UPDATE v2_registers SET v3_ready=1", &[]).unwrap();
    assert!(floor_migration_cursor(&rows).unwrap().is_none());
    assert!(!migrate_floor_page(&rows).unwrap());

    // Reconstruct the legacy layout, with more than one page and device.
    exec(&rows, "DROP TABLE v3_floor_migration", &[]).unwrap();
    exec(&rows, "DROP TABLE v3_entry_floors", &[]).unwrap();
    let floors: Floors = (0..=FLOOR_MIGRATION_PAGE)
        .map(|n| {
            let entry = [n as u8; 16];
            let floor = Floor {
                captured: 3,
                released: if n % 2 == 0 { 0 } else { 3 },
            };
            (entry, floor)
        })
        .collect();
    let entries: Vec<_> = floors.keys().copied().collect();
    for device in [[0; 16], [1; 16]] {
        exec(
            &rows,
            "INSERT INTO v3_floors(device,floors) VALUES(?,?)",
            &[blob(device), blob(encode_floors(&floors))],
        )
        .unwrap();
    }
    assert!(super::store::activate_claim_schema(&rows, 100).unwrap());
    assert!(floor_migration_pending(&rows).unwrap());
    for _ in 0..4 {
        assert!(migrate_floor_page(&rows).unwrap());
    }
    assert!(!migrate_floor_page(&rows).unwrap());
    assert!(!floor_migration_pending(&rows).unwrap());
    for device in [[0; 16], [1; 16]] {
        assert!(legacy_floors(&rows, device).unwrap().is_empty());
        assert!(named_floor_rows(&rows, device, &entries).unwrap() == floors);
    }
}

pub(crate) fn seed_pin_alarm<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    alarm_pages::seed_pin_alarm(rows)?;
    if ready(rows)? && floor_migration_pending(rows)? {
        arm(rows, rows.request_time())?;
    }
    Ok(())
}

pub(super) async fn page<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<(Response, Option<u64>)> {
    if migrate_floor_page(rows).map_err(|e| worker::Error::RustError(e.to_string()))? {
        return Ok((Response::ok("floor migration page complete")?, Some(now)));
    }
    alarm_pages::page(rows, account, now).await
}
#[derive(Clone)]
struct StoredGeneration {
    key: String,
    entries: BTreeMap<Id, u8>,
}
#[derive(Deserialize)]
struct GenerationPayload {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
}
fn generation_payload<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    rank: u64,
) -> R<Option<Vec<u8>>> {
    Ok(query::<_, GenerationPayload>(
        rows,
        "SELECT payload FROM v3_generations WHERE device=? AND rank=?",
        &[blob(device), number(rank)?],
    )?
    .pop()
    .map(|row| row.payload))
}

// v3_generations.payload may wrap its core descriptor with 0xfd, version 1,
// u32 length of the UTF-8 R2 key for the generation's mirror copy, key bytes,
// u32 entry count, then sorted
// (16-byte entry pseudonym, u8 disposition). Integers are little-endian;
// dispositions are 0 captured, 1 skipped, 2 excluded. Metadata is bounded by
// 4,096 entries and belongs to this generation row, never to the device's floors.
fn metadata_end(bytes: &[u8]) -> R<Option<usize>> {
    if bytes.first() != Some(&0xfd) {
        return Ok(None);
    }
    if bytes.len() < 10 || bytes[1] != 1 {
        return Err(corrupt());
    }
    let key_len = u32::from_le_bytes(bytes[2..6].try_into().map_err(|_| corrupt())?) as usize;
    if key_len > 512 || bytes.len() < 10 + key_len {
        return Err(corrupt());
    }
    std::str::from_utf8(&bytes[6..6 + key_len]).map_err(|_| corrupt())?;
    let start = 10 + key_len;
    let count =
        u32::from_le_bytes(bytes[start - 4..start].try_into().map_err(|_| corrupt())?) as usize;
    if count > 4096 || count > (bytes.len() - start) / 17 {
        return Err(corrupt());
    }
    let end = start + count * 17;
    if bytes.len() == end {
        return Err(corrupt());
    }
    let mut previous = None;
    for row in bytes[start..end].as_chunks::<17>().0 {
        let entry: Id = row[..16].try_into().map_err(|_| corrupt())?;
        if row[16] > 2 || previous.is_some_and(|last| last >= entry) {
            return Err(corrupt());
        }
        previous = Some(entry);
    }
    Ok(Some(end))
}
fn encode_metadata(metadata: &StoredGeneration, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xfd, 1];
    bytes.extend((metadata.key.len() as u32).to_le_bytes());
    bytes.extend(metadata.key.as_bytes());
    bytes.extend((metadata.entries.len() as u32).to_le_bytes());
    for (entry, disposition) in &metadata.entries {
        bytes.extend(entry);
        bytes.push(*disposition);
    }
    bytes.extend(payload);
    bytes
}
fn generation_metadata<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    rank: u64,
) -> R<Option<StoredGeneration>> {
    let Some(bytes) = generation_payload(rows, device, rank)? else {
        return Ok(None);
    };
    let Some(end) = metadata_end(&bytes)? else {
        return Ok(None);
    };
    let len = u32::from_le_bytes(bytes[2..6].try_into().map_err(|_| corrupt())?) as usize;
    let key = String::from_utf8(bytes[6..6 + len].to_vec()).map_err(|_| corrupt())?;
    let entries = bytes[10 + len..end]
        .as_chunks::<17>()
        .0
        .iter()
        .map(|row| Ok((row[..16].try_into().map_err(|_| corrupt())?, row[16])))
        .collect::<R<_>>()?;
    Ok(Some(StoredGeneration { key, entries }))
}
fn write_generation_metadata<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    rank: u64,
    metadata: &StoredGeneration,
) -> R<()> {
    let bytes = generation_payload(rows, device, rank)?
        .ok_or_else(|| RowsError::NotFound("generation".into()))?;
    let payload = record_payload(&bytes).map_err(core_error)?;
    exec(
        rows,
        "UPDATE v3_generations SET payload=? WHERE device=? AND rank=?",
        &[
            blob(encode_metadata(metadata, payload)),
            blob(device),
            number(rank)?,
        ],
    )
}
/// Generation effects replace their immutable snapshot but keep commit metadata.
pub(crate) fn preserve_generation_metadata<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
    payload: Vec<u8>,
) -> std::result::Result<Vec<u8>, Refusal> {
    let Some(bytes) =
        generation_payload(rows, key.device, key.rank).map_err(|_| Refusal::SetCorrupt)?
    else {
        return Ok(payload);
    };
    let Some(end) = metadata_end(&bytes).map_err(|_| Refusal::SetCorrupt)? else {
        return Ok(payload);
    };
    let mut wrapped = bytes[..end].to_vec();
    wrapped.extend(payload);
    Ok(wrapped)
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
    let captured: Vec<_> = entries
        .iter()
        .filter_map(|(entry, disposition)| (*disposition == 0).then_some(*entry))
        .collect();
    let current = named_floors(rows, device, &captured)?;
    let mut device_exists = false;
    for entry in captured {
        let floor = current.get(&entry).copied().unwrap_or_default();
        if rank < floor.captured {
            return Err(corrupt());
        }
        if rank != floor.captured {
            if !device_exists {
                ensure_floor_device(rows, device)?;
                device_exists = true;
            }
            put_floor(
                rows,
                device,
                entry,
                Floor {
                    captured: rank,
                    ..floor
                },
            )?;
        }
    }
    write_generation_metadata(
        rows,
        device,
        rank,
        &StoredGeneration {
            key: format!(
                "{account}/gen/{}/{rank:016}/{}",
                crate::hex(&device),
                crate::hex(&pub_id)
            ),
            entries,
        },
    )
}

fn release_floor<B: SqlBackend>(rows: &SqlRows<B>, device: Id, entry: Id, rank: u64) -> R<()> {
    let mut legacy = legacy_floors(rows, device)?;
    let mut floor = named_floor_rows(rows, device, &[entry])?
        .remove(&entry)
        .or_else(|| legacy.get(&entry).copied())
        .filter(|f| f.captured == rank)
        .ok_or_else(|| RowsError::Conflict("floor_rank_stale".into()))?;
    if entry_floors::live_entries(rows, device, &rows.roster()?)?.contains_key(&entry) {
        return Err(RowsError::Conflict("floor_entry_live".into()));
    }
    floor.released = rank;
    put_floor(rows, device, entry, floor)?;
    if legacy.remove(&entry).is_some() {
        write_legacy_floors(rows, device, &legacy)?;
    }
    arm(rows, rows.request_time())
}

/// Signed retention changes use v3 floors and the v3 scheduler, never legacy rows.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn lifecycle_effect<B: SqlBackend>(rows: &SqlRows<B>, effect: &Effect) -> R<bool> {
    if !matches!(
        effect,
        Effect::SetFloorRelease { .. } | Effect::RetentionWake(_)
    ) {
        return Ok(false);
    }
    if !ready(rows)? {
        return match effect {
            Effect::SetFloorRelease { .. } => Err(RowsError::Conflict("floor_rank_stale".into())),
            // The wipe keeps the policy, but no backup data exists to demote yet.
            Effect::RetentionWake(_) => Ok(true),
            _ => unreachable!(),
        };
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
        Effect::RetentionWake(deadline) => arm(rows, *deadline)?,
        _ => unreachable!(),
    }
    Ok(true)
}

/// Commit and pin release bypass the periodic cadence by making the task due now.
pub(crate) fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    exec(rows, "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=MIN(deadline,excluded.deadline)", &[SqlParam::Integer(TASK),number(now)?])
}

#[derive(Deserialize)]
struct StateRow {
    state: u8,
    quarantined_at: Option<u64>,
}

fn generation_state(
    state: u8,
    quarantined_at: Option<u64>,
) -> std::result::Result<GenerationState, Refusal> {
    Ok(match state {
        0 => GenerationState::Retained,
        1 => GenerationState::Quarantined(quarantined_at.ok_or(Refusal::SetCorrupt)?),
        2 => GenerationState::Retired,
        3 => GenerationState::Removing,
        _ => return Err(Refusal::SetCorrupt),
    })
}

pub(crate) fn commit_floor_owners<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    entries: &BTreeSet<Id>,
) -> std::result::Result<BTreeMap<GenerationKey, BTreeSet<Id>>, Refusal> {
    let names = entries.iter().copied().collect::<Vec<_>>();
    let mut owners: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for (entry, floor) in named_floors(rows, device, &names).map_err(|_| Refusal::SetCorrupt)? {
        if floor.captured != floor.released {
            owners
                .entry(GenerationKey {
                    device,
                    rank: floor.captured,
                })
                .or_default()
                .insert(entry);
        }
    }
    Ok(owners)
}

pub(crate) fn generation_floor_owners<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: Id,
    entries: &BTreeSet<Id>,
) -> std::result::Result<Vec<GenerationFloorOwner>, Refusal> {
    #[derive(Deserialize)]
    struct OwnerRow {
        #[serde(with = "serde_bytes")]
        manifest_id: Vec<u8>,
        state: u8,
        quarantined_at: Option<u64>,
    }
    commit_floor_owners(rows, device, entries)?
        .into_keys()
        .map(|key| {
            let rank = key.rank;
            let row = query::<_, OwnerRow>(
                rows,
                "SELECT manifest_id,state,quarantined_at FROM v3_generations WHERE device=? AND rank=?",
                &[blob(device), number(rank).map_err(|_| Refusal::SetCorrupt)?],
            )
            .map_err(|_| Refusal::SetCorrupt)?
            .pop()
            .ok_or(Refusal::SetCorrupt)?;
            Ok(GenerationFloorOwner {
                key,
                state: generation_state(row.state, row.quarantined_at)?,
                manifest: row.manifest_id.try_into().map_err(|_| Refusal::SetCorrupt)?,
                floors: active_rank_entries(rows, device, rank).map_err(|_| Refusal::SetCorrupt)?,
            })
        })
        .collect()
}

/// Mutable retention metadata is outside the immutable set BLOB, so transitions
/// change one row instead of rewriting all the generation's chunks.
pub(crate) fn overlay_generation<B: SqlBackend>(
    rows: &SqlRows<B>,
    mut generation: Generation,
) -> std::result::Result<Generation, Refusal> {
    generation.state = stored_generation_state(rows, generation.key)?;
    generation.floors = active_rank_entries(rows, generation.key.device, generation.key.rank)
        .map_err(|_| Refusal::SetCorrupt)?;
    Ok(generation)
}

pub(super) fn stored_generation_state<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
) -> std::result::Result<GenerationState, Refusal> {
    read_generation_state(rows, key)?.ok_or(Refusal::SetCorrupt)
}

pub(super) fn read_generation_state<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
) -> std::result::Result<Option<GenerationState>, Refusal> {
    query::<_, StateRow>(
        rows,
        "SELECT state,quarantined_at FROM v3_generations WHERE device=? AND rank=?",
        &[
            blob(key.device),
            number(key.rank).map_err(|_| Refusal::SetCorrupt)?,
        ],
    )
    .map_err(|_| Refusal::SetCorrupt)?
    .pop()
    .map(|row| generation_state(row.state, row.quarantined_at))
    .transpose()
}

/// Coalesce removals and recaptures so a handover writes each changed entry once.
pub(crate) fn generation_effect_floors<B: SqlBackend>(
    rows: &SqlRows<B>,
    effects: &[engram_core::cloud::v3::store::Effect],
) -> std::result::Result<(), Refusal> {
    apply_floor_effects(rows, effects).map_err(|_| Refusal::SetCorrupt)
}

fn apply_floor_effects<B: SqlBackend>(
    rows: &SqlRows<B>,
    effects: &[engram_core::cloud::v3::store::Effect],
) -> R<()> {
    use engram_core::cloud::v3::store::Effect as StoreEffect;
    let mut names = BTreeMap::<Id, BTreeSet<Id>>::new();
    for effect in effects {
        match effect {
            StoreEffect::Generation(g) => {
                let named = names.entry(g.key.device).or_default();
                named.extend(&g.floors);
                // Replacing an existing projection can drop entries. A new
                // generation (the publish path) has no old projection to read.
                if !query::<_, serde::de::IgnoredAny>(
                    rows,
                    "SELECT 1 FROM v3_generations WHERE device=? AND rank=?",
                    &[blob(g.key.device), number(g.key.rank)?],
                )?
                .is_empty()
                {
                    named.extend(active_rank_entries(rows, g.key.device, g.key.rank)?);
                }
            }
            StoreEffect::RemoveGenerationFloors { key, entries } => {
                names.entry(key.device).or_default().extend(entries);
            }
            _ => {}
        }
    }
    let mut devices = BTreeMap::<Id, (Floors, Floors)>::new();
    for (device, names) in names {
        let current = named_floors(rows, device, &names.into_iter().collect::<Vec<_>>())?;
        devices.insert(device, (current.clone(), current));
    }
    for effect in effects {
        match effect {
            StoreEffect::RemoveGenerationFloors { key, entries } => {
                let (_, current) = devices.get_mut(&key.device).ok_or_else(corrupt)?;
                for entry in entries {
                    let floor = current
                        .get_mut(entry)
                        .filter(|f| f.captured == key.rank && f.released != f.captured)
                        .ok_or_else(corrupt)?;
                    floor.released = key.rank;
                }
            }
            StoreEffect::Generation(g) => {
                let (_, current) = devices.get_mut(&g.key.device).ok_or_else(corrupt)?;
                for (entry, floor) in current.iter_mut() {
                    if floor.captured == g.key.rank && !g.floors.contains(entry) {
                        floor.released = g.key.rank;
                    }
                }
                for entry in &g.floors {
                    let floor = current.entry(*entry).or_default();
                    if floor.captured > g.key.rank {
                        return Err(corrupt());
                    }
                    floor.captured = g.key.rank;
                    if floor.released == g.key.rank {
                        floor.released = 0;
                    }
                }
            }
            _ => {}
        }
    }
    for (device, (before, current)) in devices {
        let mut released = Vec::new();
        let mut device_exists = effects
            .iter()
            .any(|effect| matches!(effect, StoreEffect::Head(dev, _) if *dev == device));
        for (entry, floor) in current {
            if before.get(&entry) != Some(&floor) && floor != Floor::default() {
                if !device_exists {
                    ensure_floor_device(rows, device)?;
                    device_exists = true;
                }
                put_floor(rows, device, entry, floor)?;
                if floor.captured == floor.released {
                    released.push(entry);
                }
            }
        }
        if !released.is_empty() {
            let mut legacy = legacy_floors(rows, device)?;
            let before = legacy.len();
            for entry in released {
                legacy.remove(&entry);
            }
            if legacy.len() != before {
                write_legacy_floors(rows, device, &legacy)?;
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Scan {
    cursor: Option<String>,
}
/// A counter distinguishes completed scans even with no intervening reference event.
pub(crate) fn scan_completed<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    alarm_pages::scan_completed(rows, now)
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
#[cfg(feature = "test-hooks")]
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
fn transition<B: SqlBackend>(
    rows: &SqlRows<B>,
    key: GenerationKey,
    state: u8,
    at: Option<u64>,
) -> R<()> {
    exec(
        rows,
        "UPDATE v3_generations SET state=?,quarantined_at=? WHERE device=? AND rank=?",
        &[
            SqlParam::Integer(i64::from(state)),
            at.map(number).transpose()?.unwrap_or(SqlParam::Null),
            blob(key.device),
            number(key.rank)?,
        ],
    )
}

// A scope column starts with 0xfe, mode (0 full, 1 floor sections), u32 entry
// count, sorted 16-byte pseudonyms, then the core materialized-pin descriptor.
// SqlStore::encode_record defines that descriptor: it addresses the Pin record
// containing the exact sorted object ids protected at admission and its expiry.
// Counts are little-endian. Renewal changes expiry, not the recorded membership.
pub(crate) fn record_payload(bytes: &[u8]) -> std::result::Result<&[u8], Refusal> {
    if let Some(end) = metadata_end(bytes).map_err(|_| Refusal::SetCorrupt)? {
        return Ok(&bytes[end..]);
    }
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
/// Reads the time inside a restore transaction. The request's own time was
/// taken before its body and the ownership transaction were awaited, so a
/// delayed request could otherwise pass a pin deadline that has already gone.
#[derive(Clone, Copy)]
struct TransactionClock {
    request_now: u64,
    /// A test clock header fixes the request's time; keep using it.
    fixed: bool,
    /// Test-hook clock offset, zero in production.
    offset_ms: i64,
}
impl TransactionClock {
    fn capture(req: &Request, rows_now: u64, account: &EngramAccountDo) -> Result<Self> {
        let fixed = req.headers().get(crate::TEST_CLOCK_HEADER)?.is_some();
        #[cfg(feature = "test-hooks")]
        let offset_ms = account
            .v3_hooks
            .borrow_mut()
            .transaction_offset(&account.env);
        #[cfg(not(feature = "test-hooks"))]
        let offset_ms = {
            let _ = account;
            0
        };
        Ok(Self {
            request_now: rows_now,
            fixed,
            offset_ms,
        })
    }
    fn now(&self) -> u64 {
        if self.fixed || cfg!(not(target_arch = "wasm32")) {
            return self.request_now;
        }
        crate::account_do::rows_sql::wall_clock_ms()
            .saturating_add_signed(self.offset_ms)
            .max(self.request_now)
    }
}
/// `now` is read inside the transaction that applies the effects.
fn pin_effects<B: SqlBackend>(
    rows: &SqlRows<B>,
    request: crate::account_do::routes_v2::restore_routes::RestoreRequest,
    now: u64,
) -> R<()> {
    use crate::account_do::routes_v2::restore_routes::{
        pin_deadline, RestoreRequest, MAX_ACCOUNT_PINS,
    };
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
                // A live pin already protects its exact object ids from deletion:
                // the deletion claim drops any candidate a live pin's scope
                // names, so no deletion batch may claim them. Repeating a set renews that existing reference;
                // it does not recompute moving floors or admit a new scope.
                load_pin(&store, pin_id)?;
                return set_pin_expiry(rows, pin_id, expires_at);
            }
            let key = GenerationKey { device, rank };
            let generation = store
                .generation(key)
                .map_err(core_error)?
                .ok_or_else(|| core_error(Refusal::GenerationNotRestorable))?;
            // Validate every member against one snapshot of active deletions,
            // not a fresh scan of deletion history for each object in the scope.
            let effects = store
                .transaction(|| decide::pin_set(&store, pin_id, key, expires_at, now))
                .map_err(core_error)?;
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
            alarm_pages::arm_pin(rows, expires_at)?;
        }
        RestoreRequest::Renew { pin_id, expires_at } => {
            pin_deadline(now, expires_at)?;
            let pin = load_pin(&store, pin_id)?;
            if pin.expires_at <= now {
                return Err(RowsError::Conflict("pin_expired_renew_refused".into()));
            }
            if expires_at <= pin.expires_at {
                return Err(RowsError::Conflict("pin_expiry_not_advanced".into()));
            }
            set_pin_expiry(rows, pin_id, expires_at)?;
        }
        RestoreRequest::Release { pin_id } => {
            pin_scope_row(rows, pin_id)?;
            delete_pin(rows, pin_id)?;
            arm(rows, now)?;
        }
    }
    Ok(())
}
fn load_pin<B: SqlBackend>(
    store: &super::store::SqlStore<'_, B>,
    pin_id: Id,
) -> R<engram_core::cloud::v3::store::Pin> {
    store
        .pin_by_id(pin_id)
        .map_err(core_error)?
        .ok_or_else(|| RowsError::NotFound("pin".into()))
}

fn set_pin_expiry<B: SqlBackend>(rows: &SqlRows<B>, pin_id: Id, expires_at: u64) -> R<()> {
    exec(
        rows,
        "UPDATE v2_pins SET expires_at=? WHERE pin_id=?",
        &[number(expires_at)?, blob(pin_id)],
    )?;
    alarm_pages::arm_pin(rows, expires_at)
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
        Ok(false) => Some(crate::typed_error(409, "backup_wipe_required")),
        Err(error) => Some(row_response(error)),
    }
}
fn generation_response<B: SqlBackend>(req: &Request, rows: &SqlRows<B>) -> Result<Response> {
    use crate::account_do::rows_sql::{
        decode_generation_cursor, generation_key_cursor, GENERATIONS_PAGE_ROWS,
    };
    let mut params = BTreeMap::new();
    for (key, value) in req.url()?.query_pairs() {
        if !matches!(
            key.as_ref(),
            "device" | "rank" | "after" | "floors" | "entry"
        ) {
            return Response::error("invalid_generations_query", 400);
        }
        if params
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return Response::error("duplicate_query_parameter", 400);
        }
    }
    match params.remove("floors").as_deref() {
        Some("1") => return entry_floors::response(req, rows, &params),
        Some(_) => return Response::error("invalid_generations_query", 400),
        None => {}
    }
    if params.contains_key("entry") {
        return Response::error("invalid_generations_query", 400);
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
            let metadata = generation_metadata(rows, device, rank)?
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
            quarantined_at: Option<u64>,
            object_count: u64,
            new_bytes: Option<u64>,
            size_bytes: Option<u64>,
        }
        let mut args = vec![];
        let predicate = if let Some(after) = params.get("after") {
            let (device, rank) = decode_generation_cursor(after)?;
            args.extend([blob(device), number(rank)?]);
            "WHERE (device,rank)>(?,?)"
        } else {
            ""
        };
        // The listing's commit hash authenticates the signed root manifest.
        // The stored commit_hash instead identifies a replayed publish request;
        // exposing it as a CommitRef would make cloud-only restores fail.
        let page=query::<_,ListRow>(rows,&format!("SELECT device,rank,manifest_id,head_hash AS commit_hash,published_at,state,quarantined_at,object_count,new_bytes,size_bytes FROM v3_generations {predicate} ORDER BY device,rank LIMIT {GENERATIONS_PAGE_ROWS}"),&args)?;
        let next = if page.len() == GENERATIONS_PAGE_ROWS {
            let last = page.last().unwrap();
            Some(generation_key_cursor(
                &last.device.as_slice().try_into().map_err(|_| corrupt())?,
                last.rank,
            ))
        } else {
            None
        };
        // A partial view of reservation sources cannot establish deletability.
        let sources = alarm_pages::sources(rows)?;
        let mut values = vec![];
        for row in page {
            let state = generation_state(row.state, row.quarantined_at).map_err(core_error)?;
            let key = GenerationKey {
                device: row.device.as_slice().try_into().map_err(|_| corrupt())?,
                rank: row.rank,
            };
            let mut blocked =
                delete_blocker(rows, key, &row.manifest_id, state, sources.as_ref(), || {
                    legacy_rank_entries(rows, key.device, key.rank)
                })?;
            // The list says what a deletion of this one alone would answer. The
            // only backup that a removed computer has left can go like that.
            if blocked == Some(DeleteBlocker::HoldsLastCopy)
                && may_take_last_copies(rows, key.device, &BTreeSet::from([key.rank]))?
            {
                blocked = None;
            }
            let blocked = blocked.map(DeleteBlocker::reason);
            let state_name = match state {
                GenerationState::Retained => "retained",
                GenerationState::Quarantined(_) => "quarantined",
                GenerationState::Retired => "retired",
                GenerationState::Removing => "removing",
            };
            let mut value = serde_json::json!({
                "device": crate::hex(&row.device),
                "rank": row.rank,
                "manifest_id": crate::hex(&row.manifest_id),
                "commit_hash": crate::hex(row.commit_hash.as_ref().ok_or_else(corrupt)?.as_slice()),
                "state": state_name,
                "blocked": blocked,
                "captured_at": row.published_at,
            });
            if let GenerationState::Quarantined(at) = state {
                value["restorable_until"] = decide::quarantine_deadline(at).into();
            }
            if let Some(new_bytes) = row.new_bytes {
                value["object_count"] = row.object_count.into();
                value["new_bytes"] = new_bytes.into();
            }
            if let Some(size_bytes) = row.size_bytes {
                value["size_bytes"] = size_bytes.into();
            }
            values.push(value);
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
        return crate::typed_error(409, "backup_wipe_required");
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
    let clock = TransactionClock::capture(req, rows.request_time(), account)?;
    let outcome = account
        .in_ownership_transaction(rows, move |page| {
            super::admission_fence(page).map_err(core_error)?;
            if !page.device_enrolled(&caller)? {
                return Err(RowsError::Conflict("device_not_enrolled".into()));
            }
            pin_effects(page, request, clock.now())
        })
        .await;
    match outcome {
        Ok(()) => Response::from_json(&serde_json::json!({"applied":true})),
        Err(error) => row_response(error),
    }
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn alarm<B: SqlBackend + 'static>(
    task: super::routes::AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    if matches!(task, super::routes::AlarmTask::Retention)
        && migrate_floor_page(rows).map_err(|e| worker::Error::RustError(e.to_string()))?
    {
        return Response::ok("floor migration page complete");
    }
    alarm_pages::force(task, rows, account, now).await
}

fn row_response(error: RowsError) -> Result<Response> {
    match error {
        RowsError::Conflict(code) => crate::typed_error(409, &code),
        RowsError::InvalidInput(code) => crate::typed_error(400, &code),
        RowsError::NotFound(code) => crate::typed_error(404, &code),
        error => crate::internal_error("v3_retention", &error),
    }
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
    LegacySources {
        device: Id,
        rank: u64,
        expires_at: u64,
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
    State {
        device: Id,
        rank: u64,
    },
    MetadataSizes {
        device: Id,
    },
    RewriteGeneration {
        device: Id,
        rank: u64,
    },
    CommitFloorCounters {
        device: Id,
        old: u8,
    },
}

#[cfg(feature = "test-hooks")]
fn commit_floor_counters<B: SqlBackend>(
    rows: &SqlRows<B>,
    account: &str,
    device: Id,
    old: u8,
) -> R<serde_json::Value> {
    use engram_core::cloud::v3::store::Effect as V3;
    use engram_core::{client_ops::PublishClaim, cloud::v3::claim};
    if old == 0 || old > 16 {
        return Err(RowsError::InvalidInput("fixture_generation_count".into()));
    }
    rows.atomic(||{
        let store=super::store::SqlStore::new(rows).map_err(core_error)?;
        exec(rows,"UPDATE v2_registers SET v3_ready=1 WHERE id=1",&[])?;
        let mut setup=vec![];
        let mut entries=vec![];
        for rank in 1..=old {
            let entry=[100+rank;16];entries.push((entry,0));
            setup.push(V3::Generation(Generation{key:GenerationKey{device,rank:u64::from(rank)},state:GenerationState::Retained,manifest:[rank;16],full:vec![[rank;16]],generation_section:vec![[rank;16]],sections:BTreeMap::from([(entry,vec![])]),floors:BTreeSet::from([entry])}));
        }
        setup.push(V3::Head(device,[old;16]));store.apply(&setup).map_err(core_error)?;
        for rank in 1..=old {record_commit_floors(rows,account,device,u64::from(rank),[rank;16],&[([100+rank;16],0)])?;}
        let now=rows.request_time();
        store.apply(&decide::reserve(&store,Reservation{pub_id:[60;16],device,state:ReservationState::Open,expires_at:now+DAY,unspent:1,sources:vec![]},now).map_err(core_error)?).map_err(core_error)?;
        let key=BatchKey{domain:Domain::Publish,owner:[60;16],seq_key:SeqKey::BatchSeq(0)};
        let manifest=PublishClaim{object_id:[70;16],object_type:engram_core::envelope::ObjectType::Manifest as u8,wire_len:1,wire_b3:[5;32]};
        store.apply(&decide::claim_admission(&store,decide::ClaimRequest{key,batch_id:[80;16],device,claims:vec![manifest.clone()],writer:None},now).map_err(core_error)?).map_err(core_error)?;
        for sql in ["CREATE TABLE c1_old_owners(owner_key BLOB PRIMARY KEY)","CREATE TABLE c1_old_generations(device BLOB,rank INTEGER,PRIMARY KEY(device,rank))","CREATE TABLE c1_write_audit(kind INTEGER NOT NULL)"] {exec(rows,sql,&[])?;}
        for rank in 1..=old {
            let mut owner=OwnerKey::generation(device,u64::from(rank),0);
            exec(rows,"INSERT INTO c1_old_owners VALUES(?)",&[blob(owner.encode())])?;
            owner.kind|=128;exec(rows,"INSERT INTO c1_old_owners VALUES(?)",&[blob(owner.encode())])?;
            exec(rows,"INSERT INTO c1_old_generations VALUES(?,?)",&[blob(device),number(u64::from(rank))?])?;
        }
        for (op,which) in [("INSERT","new"),("UPDATE","new"),("DELETE","old")] {
            exec(rows,&format!("CREATE TRIGGER c1_chunk_{op} AFTER {op} ON v3_set_chunks WHEN {which}.owner_key IN (SELECT owner_key FROM c1_old_owners) BEGIN INSERT INTO c1_write_audit VALUES(0); END"),&[])?;
        }
        exec(rows,"CREATE TRIGGER c1_generation_write AFTER UPDATE ON v3_generations WHEN (old.device,old.rank) IN (SELECT device,rank FROM c1_old_generations) BEGIN INSERT INTO c1_write_audit VALUES(1); END",&[])?;
        for op in ["INSERT", "UPDATE", "DELETE"] {
            exec(rows,&format!("CREATE TRIGGER c1_entry_floor_{op} AFTER {op} ON v3_entry_floors BEGIN INSERT INTO c1_write_audit VALUES(2); END"),&[])?;
        }
        exec(rows,"CREATE TRIGGER c1_head_write AFTER UPDATE OF head ON v3_floors BEGIN INSERT INTO c1_write_audit VALUES(3); END",&[])?;
        exec(rows,"CREATE TRIGGER c1_legacy_floor_write AFTER UPDATE OF floors ON v3_floors BEGIN INSERT INTO c1_write_audit VALUES(4); END",&[])?;
        let account_id=crate::decode_hex::<16>(account).ok_or_else(corrupt)?;
        let keys=claim::ReceiptKeys::derive(&[9;32]);
        let proof=decide::UploadProof{key,batch_id:[80;16],object_id:manifest.object_id,receipt:claim::mac(&keys.upload,&claim::upload_mac_input(account_id,[80;16],&manifest))};
        let rank=u64::from(old)+1;
        let generation=Generation{key:GenerationKey{device,rank},state:GenerationState::Retained,manifest:manifest.object_id,full:vec![manifest.object_id],generation_section:vec![manifest.object_id],sections:entries.iter().map(|(entry,_)|(*entry,vec![])).collect(),floors:BTreeSet::new()};
        let effects=decide::commit(&store,decide::Commit{pub_id:[60;16],expected_manifest:Some([old;16]),generation,uploads:vec![proof]},decide::Receipts{account:account_id,keys:&keys},now).map_err(core_error)?;
        store.apply(&effects).map_err(core_error)?;
        record_commit_floors(rows,account,device,rank,[60;16],&entries)?;arm(rows,now)?;
        #[derive(Deserialize,serde::Serialize)] struct Counters {chunk_writes:u64,generation_writes:u64,floor_writes:u64,head_writes:u64,legacy_floor_writes:u64}
        let counts=||->R<Counters>{query(rows,"SELECT COALESCE(SUM(kind=0),0) AS chunk_writes,COALESCE(SUM(kind=1),0) AS generation_writes,COALESCE(SUM(kind=2),0) AS floor_writes,COALESCE(SUM(kind=3),0) AS head_writes,COALESCE(SUM(kind=4),0) AS legacy_floor_writes FROM c1_write_audit",&[])?.pop().ok_or_else(corrupt)};
        let commit=counts()?;
        let mut state=store.generation(GenerationKey{device,rank:1}).map_err(core_error)?.ok_or_else(corrupt)?;
        state.state=GenerationState::Quarantined(now);store.apply(&[V3::Generation(state.clone())]).map_err(core_error)?;
        let state_only=counts()?;store.apply(&[V3::Generation(state)]).map_err(core_error)?;
        Ok(serde_json::json!({"commit":commit,"state_only":state_only,"identical":counts()?}))
    })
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
    if let Fixture::CommitFloorCounters { device, old } = &command {
        return match commit_floor_counters(rows, account_name, *device, *old) {
            Ok(value) => Response::from_json(&value),
            Err(error) => row_response(error),
        };
    }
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
    if let Fixture::State { device, rank } = &command {
        let rows = query::<_, StateRow>(
            rows,
            "SELECT state,quarantined_at FROM v3_generations WHERE device=? AND rank=?",
            &[
                blob(device),
                number(*rank).map_err(|e| worker::Error::RustError(e.to_string()))?,
            ],
        )
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
        return Response::from_json(&rows.first().map(|row| row.state));
    }
    if let Fixture::MetadataSizes { device } = &command {
        #[derive(Deserialize, serde::Serialize)]
        struct Size {
            rank: u64,
            bytes: u64,
        }
        #[derive(Deserialize)]
        struct Count {
            count: u64,
        }
        let sizes=query::<_,Size>(rows,"SELECT rank,length(payload) AS bytes FROM v3_generations WHERE device=? ORDER BY rank LIMIT 256",&[blob(device)]).map_err(|e|worker::Error::RustError(e.to_string()))?;
        let floor = query::<_, Count>(
            rows,
            "SELECT length(floors) AS count FROM v3_floors WHERE device=?",
            &[blob(device)],
        )
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
        return Response::from_json(
            &serde_json::json!({"generations":sizes,"floor_bytes":floor.first().map(|r|r.count).unwrap_or(0)}),
        );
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
                // Give commit_hash (the replay request digest) and head_hash
                // (the signed manifest digest) different fixture values so a
                // read that confuses the columns is detectable.
                exec(rows,"UPDATE v3_generations SET published_at=?,commit_hash=?,head_hash=? WHERE device=? AND rank=?",&[number(published_at)?,blob([rank as u8;32]),blob([(rank as u8).wrapping_add(1);32]),blob(device),number(rank)?])?;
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
                return Ok(generation_metadata(rows, device, rank)?.map(|m| m.key));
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
            Fixture::LegacySources {
                device,
                rank,
                expires_at,
            } => {
                let reservations: Vec<_> = (1..=40)
                    .map(|id| {
                        V3::Reservation(Reservation {
                            pub_id: [id; 16],
                            device,
                            state: ReservationState::Open,
                            unspent: 0,
                            expires_at,
                            sources: vec![GenerationKey { device, rank }],
                        })
                    })
                    .collect();
                store.apply(&reservations).map_err(core_error)?;
                super::settlement::arm(rows, expires_at)?;
            }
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
                let bytes = generation_payload(rows, device, rank)?.ok_or_else(corrupt)?;
                let payload = record_payload(&bytes).map_err(core_error)?;
                exec(
                    rows,
                    "UPDATE v3_generations SET payload=? WHERE device=? AND rank=?",
                    &[blob(payload), blob(device), number(rank)?],
                )?;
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
            Fixture::State { .. } => unreachable!(),
            Fixture::MetadataSizes { .. } => unreachable!(),
            Fixture::CommitFloorCounters { .. } => unreachable!(),
            Fixture::RewriteGeneration { device, rank } => {
                let mut generation = store
                    .generation(GenerationKey { device, rank })
                    .map_err(core_error)?
                    .ok_or_else(corrupt)?;
                generation.full.push([250; 16]);
                generation.generation_section.push([250; 16]);
                store
                    .apply(&[V3::Generation(generation)])
                    .map_err(core_error)?;
            }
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
                    if rank <= super::settlement::OPEN_RESERVATION_CAP as u64 {
                        effects.push(V3::Reservation(Reservation {
                            pub_id: id,
                            device,
                            state: ReservationState::Open,
                            unspent: 0,
                            expires_at: rows.request_time() + DAY,
                            sources: vec![GenerationKey {
                                device,
                                rank: if rank == 32 { 3 } else { 2 },
                            }],
                        }));
                    }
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
            let prefix=wrapped.len()-record_payload(&wrapped).map_err(core_error)?.len();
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
    use crate::account_do::rows_sql::{Effect, FloorRelease, RowsError};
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
                Effect::RetentionWake(rows.request_time()),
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
