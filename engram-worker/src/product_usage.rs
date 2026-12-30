//! The product meters: the four billable-unit resources in `RESOURCES`
//! (`stored_live_byte_hours`, `uploaded_bytes`, `restore_ops`,
//! `restored_bytes`). They are separate from the older cost meters (R2 ops, DO
//! rows, requests, egress, `r2_storage_byte_hours`) that track what engram
//! costs to run, and they switch on together under `ENGRAM_PRODUCT_METERS`.
//! Nothing here opens its own transaction: every write runs inside the
//! caller's transaction that also applies the counted effect or seals the
//! hour, so a product count commits or rolls back with the change it counts.
use super::*;
use std::collections::BTreeMap;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "product_usage_tests.rs"]
mod tests;

pub const RESOURCES: [UsageResource; 4] = [
    UsageResource::StoredLiveByteHours,
    UsageResource::UploadedBytes,
    UsageResource::RestoreOps,
    UsageResource::RestoredBytes,
];

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS v2_usage_product_origin(resource TEXT PRIMARY KEY, metered_since INTEGER NOT NULL)",
    "CREATE TRIGGER IF NOT EXISTS v2_usage_product_origin_set_once BEFORE UPDATE ON v2_usage_product_origin BEGIN SELECT RAISE(ABORT, 'resource metered_since is set once'); END",
    "CREATE TRIGGER IF NOT EXISTS v2_usage_product_origin_kept BEFORE DELETE ON v2_usage_product_origin BEGIN SELECT RAISE(ABORT, 'resource metered_since is set once'); END",
    "CREATE TABLE IF NOT EXISTS v2_usage_product_ack(resource TEXT PRIMARY KEY, outcome TEXT NOT NULL, stored TEXT, at INTEGER NOT NULL, relabeled_logged INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS v2_usage_live(id INTEGER PRIMARY KEY CHECK(id=1), hour INTEGER NOT NULL, level INTEGER NOT NULL, cursor INTEGER NOT NULL, byte_ms TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS v2_usage_product_open(resource TEXT NOT NULL, hour INTEGER NOT NULL, quantity INTEGER NOT NULL, PRIMARY KEY(resource,hour))",
];

#[derive(Deserialize)]
struct LiveRow {
    hour: i64,
    level: i64,
    cursor: i64,
    byte_ms: String,
}

fn live<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<StorageFoldState>> {
    if !rows.product_meters {
        return Ok(None);
    }
    let found = match rows.usage_query::<LiveRow>(
        "SELECT hour,level,cursor,byte_ms FROM v2_usage_live WHERE id=1",
        &[],
    ) {
        Ok(found) => found,
        Err(RowsError::Storage(error)) if error.contains("no such table") => return Ok(None),
        Err(error) => return Err(error),
    };
    found
        .first()
        .map(|row| {
            Ok(StorageFoldState {
                initialized: true,
                last_fold_hour: row.hour,
                gauge_at_fold: count(row.level)?,
                gauge_changed_at_ms: row.cursor,
                pending_byte_ms: row
                    .byte_ms
                    .parse()
                    .map_err(|_| storage("invalid live byte_ms".into()))?,
            })
        })
        .transpose()
}

fn save_live<B: SqlBackend>(rows: &SqlRows<B>, fold: &StorageFoldState) -> R<()> {
    rows.usage_exec(
        "INSERT OR REPLACE INTO v2_usage_live(id,hour,level,cursor,byte_ms) VALUES(1,?,?,?,?)",
        &[
            fold.last_fold_hour.into(),
            int(fold.gauge_at_fold),
            fold.gauge_changed_at_ms.into(),
            fold.pending_byte_ms.to_string().into(),
        ],
    )?;
    Ok(())
}

fn live_total<B: SqlBackend>(rows: &SqlRows<B>) -> R<u64> {
    // Pre-wipe accounts cannot publish; only v3 quota registers describe the
    // active backup plane. Existing metering folds survive the wipe unchanged.
    rows.usage_scalar(
        "SELECT CASE WHEN r.v3_ready=1 THEN r.used_bytes-r.wrapper_bytes-r.unspent_allotment-r.pending_claim_bytes-r.abandoned_kept_bytes-r.deleting_bytes ELSE 0 END AS scalar FROM (SELECT 1) LEFT JOIN v2_registers r ON r.id=1",
        &[],
    )?
    .map(count)
    .transpose()
    .map(|total| total.unwrap_or(0))
}

/// Start product metering for this account, once. Does nothing while
/// `ENGRAM_PRODUCT_METERS` is off; that switch stays off until the account
/// service's ledger has registered all four resources, because the ledger
/// refuses any batch that names an unregistered one. On first call it records
/// one immutable start (`metered_since`) per resource at `now`, so coverage
/// begins at activation even on a quiet account that never uploads or
/// restores. The `stored_live_byte_hours` level starts from the
/// account's live total from the v3 quota registers, using a keyed read rather
/// than an object scan.
pub fn activate<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    if !rows.product_meters || now == 0 || live(rows)?.is_some() {
        return Ok(());
    }
    for sql in SCHEMA {
        rows.usage_exec(sql, &[])?;
    }
    let meta = rows.usage_meta_at(now)?;
    // A backwards host clock must not introduce coverage before the service.
    let since = sql_i64(now)?.max(
        meta.origin
            .as_ref()
            .map_or(0, |origin| origin.metered_since),
    );
    for resource in RESOURCES {
        rows.usage_exec(
            "INSERT OR IGNORE INTO v2_usage_product_origin(resource,metered_since) VALUES(?,?)",
            &[resource.as_str().into(), since.into()],
        )?;
    }
    let mut fold = StorageFoldState::default();
    metering::start_fold(&mut fold, live_total(rows)?, since);
    save_live(rows, &fold)?;
    arm_drain(
        rows,
        (metering::hour_start(since) + HOUR_MS) as u64 + DRAIN_SLACK_MS,
    )
}

/// Fold at the transition's timestamp, using the level before that transition
/// for elapsed time. Replays leave the cumulative upload register unchanged.
pub fn v3_changed<B: SqlBackend>(rows: &SqlRows<B>, uploaded_before: u64) -> R<()> {
    if !rows.product_meters {
        return Ok(());
    }
    let now = rows.request_time();
    activate(rows, now)?;
    let mut meta = rows.usage_meta_at(now)?;
    if integrate(rows, &mut meta, live_total(rows)?, now, false)? != 0 {
        rows.save_usage_meta(&meta)?;
    }
    let uploaded = rows
        .usage_scalar(
            "SELECT uploaded_bytes AS scalar FROM v2_registers WHERE id=1",
            &[],
        )?
        .unwrap_or(0);
    let delta = count(uploaded)?
        .checked_sub(uploaded_before)
        .ok_or_else(|| storage("upload register regressed".into()))?;
    if delta != 0 {
        record(rows, UsageResource::UploadedBytes, delta, now)?;
    }
    Ok(())
}

pub fn record<B: SqlBackend>(
    rows: &SqlRows<B>,
    resource: UsageResource,
    quantity: u64,
    now: u64,
) -> R<()> {
    if !rows.product_meters || now == 0 || quantity == 0 {
        return Ok(());
    }
    activate(rows, now)?;
    let meta = rows.usage_meta_at(now)?;
    let hour = metering::hour_start(sql_i64(now)?).max(meta.open_floor);
    rows.usage_exec("INSERT INTO v2_usage_product_open(resource,hour,quantity) VALUES(?,?,?) ON CONFLICT(resource,hour) DO UPDATE SET quantity=quantity+excluded.quantity",
        &[resource.as_str().into(), hour.into(), SqlParam::Integer(sql_i64(quantity)?)])?;
    arm_drain(rows, (hour + HOUR_MS) as u64 + DRAIN_SLACK_MS)
}

/// Count `restored_bytes` for object GETs the edge served under a restore
/// pin. `reads` maps pin id to bytes and comes only from the edge's internal
/// meter report, which is sent once and never retried. Each pin is looked up
/// again here, at accounting time: the report can arrive after the pin
/// expired or was released, and bytes reported under a pin that is no longer
/// active (or is malformed, or belongs to another account) are not counted.
/// That can undercount a late report; it never counts reads that no active
/// pin of this account covers.
pub fn record_reads<B: SqlBackend>(rows: &SqlRows<B>, reads: &BTreeMap<String, u64>) -> R<()> {
    if !rows.product_meters {
        return Ok(());
    }
    let now = rows.product_now();
    for (pin, bytes) in reads {
        let Ok(Some(id)) = cursor_blob::<16>(Some(pin.clone())) else {
            continue;
        };
        if rows.pin(&id)?.is_some_and(|pin| pin.expires_at > now) {
            record(rows, UsageResource::RestoredBytes, *bytes, now)?;
        }
    }
    Ok(())
}

fn reason<B: SqlBackend>(
    rows: &SqlRows<B>,
    resource: UsageResource,
    hour: i64,
) -> R<Option<String>> {
    let since = rows.usage_scalar(
        "SELECT metered_since AS scalar FROM v2_usage_product_origin WHERE resource=?",
        &[resource.as_str().into()],
    )?;
    Ok(since
        .filter(|since| metering::hour_start(*since) == hour)
        .map(|since| {
            format!(
                "partial hour: resource metered since {}",
                metering::iso_timestamp(since)
            )
        }))
}

/// Emit `stored_live_byte_hours` for every completed hour up to `now` (hours
/// whose quantity is zero produce no fact), then set the level to `level`. The cost meter's storage fold
/// (`metering::fold_storage`) emits at most `MAX_FOLD_HOURS` hours per call
/// and drops the older idle hours after a longer gap. This product meter must
/// bill every hour, so it calls the fold in chunks of at most
/// `MAX_FOLD_HOURS` hours: each chunk stays bounded and the cap never
/// triggers, so no hour is dropped even after a long idle interval.
fn integrate<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &mut UsageMeta,
    level: u64,
    now: u64,
    terminal: bool,
) -> R<usize> {
    let Some(mut fold) = live(rows)? else {
        return Ok(0);
    };
    let end = sql_i64(now)?.max(fold.gauge_changed_at_ms);
    if !terminal && fold.gauge_at_fold == level && end < fold.last_fold_hour + HOUR_MS {
        // The entire unfinished interval still has one level. Keep the last
        // durable change as the cursor until the level changes or an hour ends.
        return Ok(0);
    }
    let before = fold.clone();
    let mut added = 0;
    while fold.gauge_changed_at_ms < end {
        let chunk_end = end.min(fold.last_fold_hour + metering::MAX_FOLD_HOURS as i64 * HOUR_MS);
        let gauge = fold.gauge_at_fold;
        for hour in metering::fold_storage(&mut fold, gauge, chunk_end) {
            if hour.quantity != "0" {
                added += usize::from(rows.insert_emission(
                    meta,
                    UsageResource::StoredLiveByteHours,
                    hour.period_start_ms,
                    hour.quantity,
                    reason(
                        rows,
                        UsageResource::StoredLiveByteHours,
                        hour.period_start_ms,
                    )?,
                    now,
                )?);
            }
        }
    }
    if terminal && fold.pending_byte_ms > 0 {
        added += usize::from(rows.insert_emission(
            meta,
            UsageResource::StoredLiveByteHours,
            fold.last_fold_hour,
            metering::quantity_from_byte_ms(fold.pending_byte_ms),
            Some("partial hour at account purge".into()),
            now,
        )?);
        fold.pending_byte_ms = 0;
    }
    fold.gauge_at_fold = if terminal { 0 } else { level };
    if fold != before {
        save_live(rows, &fold)?;
    }
    Ok(added)
}

#[derive(Deserialize)]
struct ProductOpen {
    hour: i64,
    quantity: i64,
}

pub fn seal<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &mut UsageMeta,
    now: u64,
    terminal: bool,
) -> R<usize> {
    if !rows.product_meters {
        return Ok(0);
    }
    activate(rows, now)?;
    // Activation may have created usage_meta in this same transaction.
    let mut added = integrate(rows, meta, live_total(rows)?, now, terminal)?;
    let cutoff = metering::hour_start(sql_i64(now)?) + if terminal { HOUR_MS } else { 0 };
    for resource in RESOURCES.into_iter().skip(1) {
        let open = rows.usage_query::<ProductOpen>("SELECT hour,quantity FROM v2_usage_product_open WHERE resource=? AND hour<? ORDER BY hour LIMIT ?",
            &[resource.as_str().into(), cutoff.into(), int(SEAL_PAGE_HOURS as u64)])?;
        for row in open.iter() {
            added += usize::from(rows.insert_emission(
                meta,
                resource,
                row.hour,
                count(row.quantity)?.to_string(),
                reason(rows, resource, row.hour)?,
                now,
            )?);
            rows.usage_exec(
                "DELETE FROM v2_usage_product_open WHERE resource=? AND hour=?",
                &[resource.as_str().into(), row.hour.into()],
            )?;
        }
    }
    Ok(added)
}

pub fn fold_floor<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<i64>> {
    let mut floor = live(rows)?.map(|fold| fold.last_fold_hour);
    if floor.is_some() {
        for resource in RESOURCES.into_iter().skip(1) {
            if let Some(hour) = rows.usage_scalar(
                "SELECT MIN(hour) AS scalar FROM v2_usage_product_open WHERE resource=?",
                &[resource.as_str().into()],
            )? {
                floor = Some(floor.unwrap().min(hour));
            }
        }
    }
    Ok(floor)
}

#[derive(Deserialize)]
struct OriginAck {
    resource: String,
    metered_since: i64,
    outcome: Option<String>,
    stored: Option<String>,
    at: Option<i64>,
    relabeled_logged: Option<i64>,
    explicit_null: i64,
}

impl OriginAck {
    fn start(&self) -> StartAck<'_> {
        StartAck {
            outcome: self.outcome.as_deref(),
            stored: self.stored.as_deref(),
            no_resource_origin: self.outcome.as_deref() == Some("refused")
                && self.stored.is_none()
                && self.explicit_null == 1,
        }
    }
}

fn settled(ack: StartAck<'_>, sent: &str) -> bool {
    ack.recorded(sent)
        || (ack.kind() == StartOutcome::Refused
            && (ack.no_resource_origin
                || ack.stored.and_then(metering::parse_iso_instant).is_some()))
}

// Store explicit null separately so an older reader still sees `refused`
// with SQL NULL. The timestamp ties the marker to the ack that wrote it;
// unmarked refusals may instead have omitted `stored` entirely.
const EXPLICIT_NULL_PREFIX: &str = "@explicit-null:";

fn origins<B: SqlBackend>(rows: &SqlRows<B>) -> R<Vec<Tracked<OriginAck>>> {
    if live(rows)?.is_none() {
        return Ok(Vec::new());
    }
    let [live, uploaded, restore, restored] = RESOURCES.map(|r| r.as_str().into());
    rows.usage_query("SELECT o.resource,o.metered_since,a.outcome,a.stored,a.at,a.relabeled_logged,m.at IS NOT NULL AS explicit_null FROM v2_usage_product_origin o LEFT JOIN v2_usage_product_ack a ON a.resource=o.resource LEFT JOIN v2_usage_product_ack m ON m.resource=? || o.resource AND m.at=a.at WHERE o.resource IN (?,?,?,?) LIMIT 4",
        &[EXPLICIT_NULL_PREFIX.into(), live, uploaded, restore, restored])
}

pub fn starts_to_send<B: SqlBackend>(rows: &SqlRows<B>) -> R<BTreeMap<String, String>> {
    Ok(origins(rows)?
        .iter()
        .filter(|row| !settled(row.start(), &metering::iso_timestamp(row.metered_since)))
        .map(|row| {
            (
                row.resource.clone(),
                metering::iso_timestamp(row.metered_since),
            )
        })
        .collect())
}

pub fn acknowledge<B: SqlBackend>(
    rows: &SqlRows<B>,
    report: &mut OutcomeReport,
    sent: &BTreeMap<String, String>,
    response: &metering::IngestResponse,
    now: u64,
) -> R<()> {
    if sent.is_empty() {
        return Ok(());
    }
    let origins = origins(rows)?;
    for (resource, since) in sent {
        let reply = response.metered_since_by_resource.get(resource);
        let outcome = reply.map_or("absent", |ack| ack.outcome.as_str());
        let stored = reply.and_then(|ack| ack.stored.as_ref());
        let ack = StartAck {
            outcome: Some(outcome),
            stored: stored.and_then(|stored| stored.as_deref()),
            no_resource_origin: outcome == "refused" && stored == Some(&None),
        };
        let origin = origins.iter().find(|row| row.resource == *resource);
        let previous = origin.map_or_else(StartAck::default, |row| row.start());
        if ack.keep_previous(previous) {
            report.retry_starts |= !settled(previous, since);
            continue;
        }
        report.retry_starts |= !settled(ack, since);
        let already_logged = origin.is_some_and(|row| row.relabeled_logged == Some(1));
        let relabeled = reply.and_then(|ack| ack.relabeled_complete_hours);
        let log_relabel = ack.recorded(since) && relabeled.is_some() && !already_logged;
        if log_relabel {
            #[cfg(target_arch = "wasm32")]
            worker::console_log!(
                "usage coverage for {} relabeled {} complete hours",
                resource,
                relabeled.unwrap()
            );
        }
        if ack.new_incident(previous, since) {
            report
                .new_resource_start_incidents
                .push(ProductStartIncident {
                    resource: resource.clone(),
                    outcome: outcome.to_owned(),
                    stored: ack.stored.map(str::to_owned),
                    no_origin: ack.no_resource_origin,
                });
        }
        rows.usage_exec("INSERT INTO v2_usage_product_ack(resource,outcome,stored,at,relabeled_logged) VALUES(?,?,?,?,?) ON CONFLICT(resource) DO UPDATE SET outcome=excluded.outcome,stored=excluded.stored,at=excluded.at,relabeled_logged=MAX(relabeled_logged,excluded.relabeled_logged)",
            &[resource.clone().into(), outcome.into(), ack.stored.map_or(SqlParam::Null, Into::into), int(now), i64::from(log_relabel).into()])?;
        if ack.no_resource_origin {
            rows.usage_exec("INSERT OR REPLACE INTO v2_usage_product_ack(resource,outcome,at) VALUES(?,'refused',?)",
                &[format!("{EXPLICIT_NULL_PREFIX}{resource}").into(), int(now)])?;
        } else if previous.no_resource_origin {
            rows.usage_exec(
                "DELETE FROM v2_usage_product_ack WHERE resource=?",
                &[format!("{EXPLICIT_NULL_PREFIX}{resource}").into()],
            )?;
        }
    }
    Ok(())
}

pub fn summary<B: SqlBackend>(rows: &SqlRows<B>) -> R<serde_json::Value> {
    let mut values = serde_json::Map::new();
    let fold = live(rows)?;
    let origins = origins(rows)?;
    let now =
        sql_i64(rows.product_now())?.max(fold.as_ref().map_or(0, |fold| fold.gauge_changed_at_ms));
    let hour = metering::hour_start(now).max(rows.usage_meta()?.open_floor);
    for resource in RESOURCES {
        let origin = origins.iter().find(|row| row.resource == resource.as_str());
        let quantity = if origin.is_none() {
            None
        } else if resource == UsageResource::StoredLiveByteHours {
            fold.as_ref().map(|fold| {
                let partial = if fold.last_fold_hour == hour {
                    fold.pending_byte_ms
                } else {
                    0
                };
                let cursor = fold.gauge_changed_at_ms.max(hour);
                metering::quantity_from_byte_ms(
                    partial + now.saturating_sub(cursor) as u128 * fold.gauge_at_fold as u128,
                )
            })
        } else {
            rows.usage_scalar(
                "SELECT quantity AS scalar FROM v2_usage_product_open WHERE resource=? AND hour=?",
                &[resource.as_str().into(), hour.into()],
            )?
            .map(|n| n.to_string())
        };
        values.insert(resource.as_str().into(), serde_json::json!({
            "current_hour": origin.map(|_| metering::iso_hour(hour)),
            "quantity": quantity,
            "metered_since": origin.map(|row| row.metered_since),
            "metered_since_iso": origin.map(|row| metering::iso_timestamp(row.metered_since)),
            "ledger_metered_since": {
                "outcome": origin.and_then(|row| row.outcome.clone()),
                "stored": origin.and_then(|row| row.stored.clone()),
                "at": origin.and_then(|row| row.at),
                "incident": origin.is_some_and(|row| row.start().incident(&metering::iso_timestamp(row.metered_since))),
            }
        }));
    }
    Ok(values.into())
}
