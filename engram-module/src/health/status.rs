use crate::*;

/// Loud-staleness labels, derived from the thresholds they describe so the
/// text cannot disagree with the gate. These previously said "within 24h"
/// while StaleLoud had moved to three days with the daily cadence -- a status
/// line that names a number the code no longer uses is the reporter-versus-
/// gate disagreement this module keeps paying for, in one more costume.
pub(crate) const LOUD_STALE_DAYS: u64 =
    engram_core::scheduler::HARD_BOUND_MS / engram_core::scheduler::FULL_CAPTURE_CADENCE_MS;

pub(crate) const PUBLISH_LOUD_STALE_DAYS: u64 =
    engram_core::scheduler::PUBLISH_STALE_MS / engram_core::scheduler::FULL_CAPTURE_CADENCE_MS;

pub(crate) fn capture_stale_loud_label() -> String {
    format!("STALE: no backup within {LOUD_STALE_DAYS} days")
}

pub(crate) fn publish_stale_loud_label() -> String {
    format!("STALE: nothing reached the cloud within {PUBLISH_LOUD_STALE_DAYS} days")
}

/// Published rows the saturation alarm reads; the store's aggregate count and
/// interval check stand in for older history.
pub(crate) const SATURATION_HISTORY_ROWS: usize = 3;

#[cfg(test)]
pub(crate) fn saturation_history_status(
    history: Option<&engram_store::PublishedHistory>,
    capture_gated: bool,
    kf: Option<&keystore::KeystoreFile>,
    ks: Option<&keystore::Keystore>,
) -> serde_json::Value {
    saturation_history_status_with_local_manifest(history, capture_gated, kf, ks, None)
}

pub(crate) fn saturation_history_status_with_local_manifest(
    history: Option<&engram_store::PublishedHistory>,
    capture_gated: bool,
    kf: Option<&keystore::KeystoreFile>,
    ks: Option<&keystore::Keystore>,
    local_manifest: Option<(u64, &Result<Vec<engram_core::commit::Entry>, String>)>,
) -> serde_json::Value {
    let rows = history
        .map(|h| &h.recent[h.recent.len().saturating_sub(SATURATION_HISTORY_ROWS)..])
        .unwrap_or_default();
    let mut status =
        saturation_status_with_local_manifest(rows, capture_gated, kf, ks, local_manifest);
    if status["sampleCount"].as_u64().unwrap_or(0) > 0 {
        if let Some(history) = history {
            status["sampleCount"] = json!(history.sample_count);
            // Core validates the two recent intervals. A history-wide duplicate
            // flag cannot invalidate a later, well-formed trend.
        }
    }
    status
}

#[cfg(test)]
pub(crate) fn saturation_status(
    rows: &[engram_store::GenerationRow],
    capture_gated: bool,
    kf: Option<&keystore::KeystoreFile>,
    ks: Option<&keystore::Keystore>,
) -> serde_json::Value {
    saturation_status_with_local_manifest(rows, capture_gated, kf, ks, None)
}

pub(crate) fn saturation_status_with_local_manifest(
    rows: &[engram_store::GenerationRow],
    capture_gated: bool,
    kf: Option<&keystore::KeystoreFile>,
    ks: Option<&keystore::Keystore>,
    local_manifest: Option<(u64, &Result<Vec<engram_core::commit::Entry>, String>)>,
) -> serde_json::Value {
    let measurements = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let is_latest = index + 1 == rows.len();
            if !is_latest {
                // Swept generations are history points only. Their timestamps
                // remain useful for the interval trend, while their byte
                // accounting is intentionally not fed to the predicate.
                return engram_core::saturation::GenerationMeasurement {
                    captured_at: row.created_at,
                    ..Default::default()
                };
            }

            // The newest sample determines the ratio, so its denominator comes
            // from the manifest body itself; when staging is gone or the
            // manifest cannot be opened, None must reach classify unchanged.
            let cached_entries = local_manifest
                .filter(|(generation, _)| *generation == row.device_seq)
                .map(|(_, entries)| entries);
            let manifest_objects = kf.zip(ks).and_then(|(kf, ks)| {
                let staging_dir = kf.data_dir().join("staging").join(hex16(&row.pub_id));
                if !staging_dir.is_dir() {
                    return None;
                }
                match cached_entries {
                    Some(Ok(entries)) => Some(manifest_object_count_from_entries(entries)),
                    Some(Err(_)) => None,
                    None => manifest_object_count(row, kf, ks),
                }
            });
            engram_core::saturation::GenerationMeasurement {
                captured_at: row.created_at,
                uploaded_objects: row.uploaded_objects,
                manifest_objects,
                uploaded_bytes: row.uploaded_bytes,
                staged_bytes: Some(row.staged_bytes),
            }
        })
        .collect::<Vec<_>>();
    let report = engram_core::saturation::classify(&measurements, capture_gated);
    json!({
        "state": report.state.as_str(),
        "saturationRatio": report.saturation_ratio,
        "uploadedObjects": report.uploaded_objects,
        "manifestObjects": report.manifest_objects,
        "uploadedBytes": report.uploaded_bytes,
        "stagedBytes": report.staged_bytes,
        "intervalSeconds": report.interval_seconds,
        "intervalTrend": report.interval_trend.as_str(),
        "sampleCount": report.sample_count,
    })
}

/// A PageDb entry's cap escalation on its last capture, for `backup.status`
/// and the `backup.run` reply: the share it was given, whether the repack
/// selection had to grow past the ordinary rule to fit it, and what that cost.
/// Null when the capture ran without a share (journals from before cap
/// escalation was wired).
pub(crate) fn cap_escalation_json(
    escalation: Option<engram_core::staging::CapEscalationStatus>,
) -> serde_json::Value {
    match escalation {
        None => serde_json::Value::Null,
        Some(escalation) => json!({
            "fired": escalation.fired,
            "target": escalation.target,
            "limit": escalation.limit,
            "unescalatedClosure": escalation.unescalated_closure,
            "projectedClosure": escalation.projected_closure,
            "slabsRepacked": escalation.slabs_repacked,
            "pagesMoved": escalation.pages_moved,
        }),
    }
}

/// Log that a PageDb entry finished capturing: how big the database is, how
/// many pages were copied while its read transaction was held (changed pages
/// plus unchanged pages of slabs being repacked) and in how many contiguous
/// runs, how many free pages were backed up as zeros instead of their leftover
/// deleted bytes, and how long that hold lasted. A module owner asks these to
/// judge what a capture costs their database.
///
/// `is_base` says whether the capture wrote a whole new page map. With no slab
/// or page escalated, a Base may still have been cap escalation's choice: it
/// drops the predecessor maps from the closure without moving a page.
///
/// For an entry with `exclude_tables` a second line names the excluded tables,
/// how many b-trees and pages were emptied, and every trigger that writes
/// across the exclusion boundary, so the owner sees what a restore will need.
pub(crate) fn log_page_db_capture(
    entry_id: &str,
    status: &engram_core::staging::PageDbStatus,
    exclusion: Option<&engram_core::staging::PageDbExclusionStatus>,
) {
    let (escalated_slabs, escalated_pages) = status
        .cap_escalation
        .map_or((0, 0), |cap| (cap.slabs_repacked, cap.pages_moved));
    let unix_ms = |time: Option<std::time::SystemTime>| {
        time.and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_millis() as u64)
    };
    tracing::info!(
        entry_id,
        n_pages = status.page_count,
        n_copied_pages = status.selected_pages,
        n_ranges = status.selected_ranges,
        n_zeroed_pages = status.zeroed_pages,
        read_began_at_ms = unix_ms(status.read_began),
        read_ended_at_ms = unix_ms(status.read_ended),
        read_hold_ms = status.read_transaction_hold.as_secs_f64() * 1000.0,
        n_old_parts_rewritten = status.age_repacked_slabs,
        is_base = status.is_base,
        n_parts_rewritten_for_limit = escalated_slabs,
        n_pages_moved_for_limit = escalated_pages,
        "read a database for the backup"
    );
    if let Some(exclusion) = exclusion {
        tracing::info!(
            entry_id,
            tables = %exclusion.tables.join(","),
            n_trees = exclusion.trees.len(),
            n_tree_pages = exclusion.tree_pages,
            n_free_pages = exclusion.free_pages,
            n_warnings = exclusion.warnings.len(),
            detail = %exclusion.warnings.join("; "),
            "left tables out of a database's backup, as its module asked"
        );
    }
}

/// The `excludeTables` block of one PageDb entry in `backup.run` and
/// `backup.status` (camelCase like every key on those surfaces; the catalog
/// key it reports on is `exclude_tables`); null for an entry that declares
/// none.
pub(crate) fn page_db_exclusion_json(
    exclusion: Option<&engram_core::staging::PageDbExclusionStatus>,
) -> serde_json::Value {
    match exclusion {
        None => serde_json::Value::Null,
        Some(exclusion) => json!({
            "tables": exclusion.tables,
            "trees": exclusion.trees,
            "treePages": exclusion.tree_pages,
            "freePages": exclusion.free_pages,
            "trunks": exclusion.trunks,
            "warnings": exclusion.warnings,
        }),
    }
}

/// Assign each additional payload object to one entry for budget planning.
/// Module entries take precedence over repo entries: omitting a repo cannot
/// make room for an object still required by a module.
pub(crate) fn generation_payload_charges<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a [engram_core::staging::StagedItem])>,
    dedup: &engram_core::dedup::DedupMap,
) -> (
    std::collections::BTreeMap<String, u64>,
    std::collections::HashSet<[u8; 16]>,
) {
    let entries: Vec<_> = entries.into_iter().collect();
    let mut objects = std::collections::HashSet::new();
    let mut counts = std::collections::BTreeMap::new();
    for (entry_id, items) in entries
        .iter()
        .filter(|(id, _)| !id.starts_with("repo/"))
        .chain(entries.iter().filter(|(id, _)| id.starts_with("repo/")))
    {
        let added = engram_core::staging::entry_closure(items)
            .filter(|reference| {
                let id = (reference.object_type == engram_core::envelope::ObjectType::Chunk)
                    .then(|| dedup.to_objref(&reference.digest))
                    .flatten()
                    .map_or(reference.object_id, |object| object.object_id);
                objects.insert(id)
            })
            .count();
        counts.insert((*entry_id).to_string(), added as u64);
    }
    (counts, objects)
}

/// `ms` (UTC milliseconds since the Unix epoch) as `YYYY-MM-DDTHH:MM:SSZ`,
/// the same second-precision form the Worker uses for its own ISO fields.
pub(crate) fn iso_utc_from_ms(ms: u64) -> String {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let days = (ms / DAY_MS) as i64;
    let in_day = ms % DAY_MS;
    let (hour, minute, second) = (
        in_day / 3_600_000,
        in_day % 3_600_000 / 60_000,
        in_day % 60_000 / 1000,
    );
    // Convert the day count since the Unix epoch into a proleptic Gregorian
    // year, month and day (Howard Hinnant's civil_from_days algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `backup.status.gc` when no `/state` numbers can be shown: no cloud, no
/// credential, or a failed or malformed read. Every number is null, never
/// zero, so an unread account cannot pass for an idle one.
pub(crate) fn gc_status_unknown(
    configured: bool,
    account: Option<String>,
    error: Option<String>,
) -> serde_json::Value {
    json!({
        "configured": configured,
        "error": error,
        "account": account,
        "retentionKeepGenerations": null,
        "retentionKeepDays": null,
        "pendingDeletion": null,
        "objectStates": null,
        "refundedPendingDeletion": null,
        "reclamationTasks": null,
        "signinCodes": null,
        "metering": null,
    })
}

/// `backup.status.gc` from the account's `/state` reply: the reclamation
/// backlog per object state, uploads refunded and awaiting deletion, each
/// reclamation task's next deadline and cursor, the retention policy and the
/// usage metering summary. A required field missing or of the wrong type turns the
/// whole section into [`gc_status_unknown`] with the reason, so a partial
/// reply never shows as a mix of real numbers and made-up zeros.
///
/// Every `...Ms` field is UTC milliseconds as the Worker sends it, shown
/// beside the same instant as an ISO time.
pub(crate) fn gc_status_from_state(
    account: String,
    state: &serde_json::Value,
    now_ms: u64,
) -> serde_json::Value {
    match render_gc_state(state, now_ms) {
        Ok(mut rendered) => {
            rendered["configured"] = json!(true);
            rendered["error"] = serde_json::Value::Null;
            rendered["account"] = json!(account);
            rendered
        }
        Err(error) => gc_status_unknown(true, Some(account), Some(error)),
    }
}

pub(crate) fn render_gc_state(
    state: &serde_json::Value,
    now_ms: u64,
) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    fn field<'a>(parent: &'a Value, path: &str, name: &str) -> Result<&'a Value, String> {
        parent
            .get(name)
            .ok_or_else(|| format!("/state omitted {path}{name}"))
    }
    fn count(parent: &Value, path: &str, name: &str) -> Result<u64, String> {
        field(parent, path, name)?
            .as_u64()
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    fn optional_count(parent: &Value, path: &str, name: &str) -> Result<Option<u64>, String> {
        let value = field(parent, path, name)?;
        if value.is_null() {
            return Ok(None);
        }
        value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    fn optional_text(parent: &Value, path: &str, name: &str) -> Result<Value, String> {
        let value = field(parent, path, name)?;
        if value.is_null() || value.is_string() {
            Ok(value.clone())
        } else {
            Err(format!("/state returned malformed {path}{name}"))
        }
    }
    fn flag(parent: &Value, path: &str, name: &str) -> Result<bool, String> {
        field(parent, path, name)?
            .as_bool()
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    // An instant as both the Worker's milliseconds and an ISO time.
    fn instant(ms: Option<u64>) -> (Value, Value) {
        (json!(ms), json!(ms.map(iso_utc_from_ms)))
    }
    fn ledger_ack(usage: &Value, name: &str) -> Result<Value, String> {
        let path = format!("usage.{name}.");
        let ack = field(usage, "usage.", name)?;
        let (at_ms, at) = instant(optional_count(ack, &path, "at")?);
        Ok(json!({
            "outcome": optional_text(ack, &path, "outcome")?,
            "stored": optional_text(ack, &path, "stored")?,
            "atMs": at_ms,
            "at": at,
            "incident": flag(ack, &path, "incident")?,
        }))
    }

    // The Worker stores "no generation-count policy" as 0 (a policy always
    // keeps at least one generation, so 0 is never a real limit) and "no age
    // limit" as null. Both are shown as null: a 0 here would read as "keep
    // nothing".
    let keep_generations =
        optional_count(state, "", "retention_keep_generations")?.filter(|keep| *keep > 0);
    let keep_days = optional_count(state, "", "retention_keep_days")?;

    let v3: engram_core::publish::V3ReclamationStatus =
        serde_json::from_value(field(state, "", "v3")?.clone())
            .map_err(|e| format!("/state returned missing or malformed v3: {e}"))?;
    let r = v3.registers;
    let object_states = json!({
        "Claimed": {"objects": r.pending_claim_objects, "bytes": r.pending_claim_bytes},
        "Live": {"objects": r.live_objects, "bytes": r.live_bytes},
        "DeletePending": {"objects": r.deleting_objects, "bytes": r.deleting_bytes},
        // v3 does not retain a cumulative ledger of deleted or refunded ids.
        "Deleted": {"objects": null, "bytes": null},
    });
    let tasks = json!({"epoch": v3.sweep.epoch, "phase": v3.sweep.phase,
        "lastCompletedAtMs": v3.sweep.last_completed_at_ms});

    let usage = field(state, "", "usage")?;
    let (metered_since_ms, metered_since) =
        instant(optional_count(usage, "usage.", "metered_since")?);
    // 0 means no hour has been emitted to the ledger yet.
    let (watermark_ms, watermark_hour) = instant(
        Some(count(usage, "usage.", "emitted_watermark")?).filter(|watermark| *watermark > 0),
    );
    let (drain_deadline_ms, drain_deadline) =
        instant(optional_count(usage, "usage.", "drain_deadline")?);
    let metering = json!({
        "product": usage.get("product").cloned().unwrap_or(serde_json::Value::Null),
        "meteredSinceMs": metered_since_ms,
        "meteredSince": metered_since,
        "meteredSinceSource": optional_text(usage, "usage.", "metered_since_source")?,
        "watermarkMs": watermark_ms,
        "watermarkHour": watermark_hour,
        "pendingFacts": count(usage, "usage.", "pending_facts")?,
        "flaggedFacts": count(usage, "usage.", "flagged_facts")?,
        "drainDeadlineMs": drain_deadline_ms,
        "drainDeadline": drain_deadline,
        "ledgerRefused": field(usage,"usage.","ledger_refused")?.clone(),
        "ledgerMeteredSince": ledger_ack(usage, "ledger_metered_since")?,
        "ledgerWatermark": ledger_ack(usage, "ledger_watermark")?,
    });
    let signin_codes = state.get("signin_codes").and_then(|codes| {
        Some(json!({
            "oldestSeenAt": codes.get("oldest_seen_at")?.as_u64()?,
            "expiryCutoff": now_ms.saturating_sub(codes.get("expiry_window_ms")?.as_u64()?),
        }))
    });

    Ok(json!({
        "retentionKeepGenerations": keep_generations,
        "retentionKeepDays": keep_days,
        "pendingDeletion": r.deleting_objects,
        "objectStates": object_states,
        "refundedPendingDeletion": {"objects": r.abandoned_kept_objects, "bytes": r.abandoned_kept_bytes},
        "reclamationTasks": tasks,
        "signinCodes": signin_codes,
        "metering": metering,
    }))
}

/// Report the distinct object total recorded by the capture gate. Per-entry
/// support counts can overlap and omit the root, so summing them is only a
/// fallback for older rows that lack a recorded total.
pub(crate) fn generation_closure_status(
    published: &[engram_store::GenerationRow],
    latest: Option<&engram_store::GenerationRow>,
) -> serde_json::Value {
    let to_sample = |row: &engram_store::GenerationRow| {
        let closure_objects = row.generation_closure_objects.or_else(|| {
            row.generation_closure_entries.as_ref().map(|entries| {
                engram_core::reference_budget::generation_closure_over_cap(entries)
                    .map(|projection| projection.used)
                    .unwrap_or_else(|over_cap| over_cap.used)
            })
        });
        engram_core::reference_budget::GenerationClosureSample {
            captured_at: row.created_at,
            closure_objects,
            entry_objects: row.generation_closure_entries.clone(),
        }
    };
    let mut samples: Vec<_> = published.iter().map(to_sample).collect();
    if let Some(row) = latest.filter(|row| !row.published) {
        samples.push(to_sample(row));
    }
    let report = engram_core::reference_budget::classify_generation_closure(
        &samples,
        engram_core::reference_budget::GENERATION_CLOSURE_LIMIT,
    );
    let horizon =
        |state: engram_core::reference_budget::HorizonState, days: Option<f64>| match state {
            engram_core::reference_budget::HorizonState::Unknown => json!("unknown"),
            engram_core::reference_budget::HorizonState::NotGrowing => json!("notGrowing"),
            engram_core::reference_budget::HorizonState::CountingDown => {
                json!({ "countingDown": { "days": days } })
            }
        };
    json!({
        "limit": report.limit,
        "used": report.used,
        "horizon": horizon(report.horizon, report.days_to_budget),
        "topConsumers": report.top_consumers.iter().map(|entry| json!({
            "entryId": entry.entry_id,
            "objects": entry.objects,
        })).collect::<Vec<_>>(),
    })
}

/// Machine-readable publish progress — one renderer for the health metrics
/// and `backup.status`, so the two surfaces cannot drift apart in shape.
/// Idle is explicit (`state: "idle"`), and every count is null rather than
/// zero when no publication is in flight: zero would claim a publish that
/// has uploaded nothing, which is a different fact from no publish at all.
pub(crate) fn publish_metrics_json(publish: &PublishHealth, now_unix: u64) -> serde_json::Value {
    json!({
        "state": if publish.in_flight { "in_flight" } else { "idle" },
        "generation": publish.generation.filter(|_| publish.in_flight),
        "claimedBatches": publish.in_flight.then_some(publish.claimed_batches),
        "uploadedBatches": publish.in_flight.then_some(publish.uploaded_batches),
        "totalBatches": publish.total_batches.filter(|_| publish.in_flight),
        "reservationExpiresAtUnixMs": publish
            .reservation_expires_at_ms
            .filter(|_| publish.in_flight),
        "reservationExpiresInSeconds": publish
            .reservation_expires_at_ms
            .filter(|_| publish.in_flight)
            .map(|ms| (ms / 1000).saturating_sub(now_unix)),
    })
}

/// One `backup.status` read: the value, or `None` with the failure named in
/// `errors`, so the caller renders unknown instead of a default.
pub(crate) fn status_read<T, E: std::fmt::Display>(
    errors: &mut Vec<String>,
    what: &str,
    result: Result<T, E>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            errors.push(format!("{what}: {error}"));
            None
        }
    }
}

impl EngramState {
    pub(crate) fn status(&self, params: &serde_json::Value) -> serde_json::Value {
        // Every store or keystore read that fails is named in `readErrors`, and
        // the field it would have filled reads as unknown (null), never as the
        // empty or zero value a healthy idle account would show: a status that
        // turns a failed read into "nothing to publish" is a false all-clear.
        let mut read_errors: Vec<String> = Vec::new();
        let (reported, file_error) = match self.reporting_enrollment(true) {
            Ok(enrollment) => (enrollment, None),
            Err(detail) => (None, Some(detail)),
        };
        let (plain, enrollment, key_error) = match reported {
            Some(enrolled) => (
                Some(enrolled.state),
                enrolled.keys,
                enrolled
                    .key_failure
                    .as_ref()
                    .map(keystore::KeyFailure::report),
            ),
            None => (None, None, None),
        };
        if let Some(error) = &key_error {
            read_errors.push(error.clone());
        }
        let file_unreadable = file_error.is_some();
        let keystore_error = file_error.or(key_error.clone());
        let store = self.store.as_ref();
        let schema_head = store
            .and_then(|store| status_read(&mut read_errors, "schema head", store.schema_head()));

        // Latest generation + staleness from the ledger.
        let latest_row = store
            .and_then(|store| {
                status_read(
                    &mut read_errors,
                    "latest generation",
                    store.generation(None),
                )
            })
            .flatten();
        // What the last full capture had to leave out stays true until another
        // full capture has looked again.
        let latest_full_row = store
            .and_then(|store| {
                status_read(
                    &mut read_errors,
                    "latest full generation",
                    store.newest_full_generation(),
                )
            })
            .flatten();
        // Whether this device has EVER published, which is what the `stage`
        // field reports. Distinct from `latest` above: the newest generation is
        // unpublished for the whole of every capture and upload. `None` when
        // the ledger could not be read.
        let newest_published_read = store.map(|store| {
            status_read(
                &mut read_errors,
                "newest published generation",
                store.newest_published_generation(),
            )
        });
        let (newest_published, ever_published): (_, Option<bool>) = match newest_published_read {
            None => (None, Some(false)),
            Some(None) => (None, None),
            Some(Some(row)) => {
                let ever = row.is_some();
                (row, Some(ever))
            }
        };
        let mut last_journal_sizes = None;
        let mut shared_journal = None;
        let page_db_fragmentation = match (
            latest_row.as_ref(),
            self.keystore.as_ref(),
            enrollment.as_ref(),
        ) {
            (Some(row), Some(kf), Some(ks)) => match ks.bmk_for_epoch(row.key_epoch) {
                Some(_) => {
                    let read = self.journal_summary(row, ks);
                    let fragmentation = match &read {
                        Ok(journal) => {
                            last_journal_sizes = Some(journal.sizes);
                            json!({
                                "state": "observed",
                                "generation": row.device_seq,
                                "entries": journal.page_db.iter().map(|(entry_id, status)| json!({
                                    "entryId": entry_id,
                                    "pageCount": status.page_count,
                                    "mapSeq": status.seq,
                                    "isBase": status.is_base,
                                    "slabsWritten": status.slabs_written,
                                    "slabsReused": status.slabs_reused,
                                    "repackedSlabs": status.repacked_slabs,
                                    "ageRepackedSlabs": status.age_repacked_slabs,
                                    "closureObjects": status.closure_objects,
                                    "capEscalation": cap_escalation_json(status.cap_escalation),
                                    // A Base on every capture is a full re-upload of
                                    // the database each day; name it plainly.
                                    "capture": if status.is_base { "base" } else { "patch" },
                                    "headMapSource": status.head_map_source.map(|source| source.as_str()),
                                    "pageMapCache": page_map_cache_write_status(kf, entry_id),
                                    "excludeTables": page_db_exclusion_json(journal.page_db_exclusions.get(entry_id)),
                                })).collect::<Vec<_>>(),
                            })
                        }
                        Err(error) => json!({
                            "state": "unknown",
                            "error": format!("latest staging journal is unavailable: {error:?}"),
                        }),
                    };
                    // The published view may show the same generation. Hand it
                    // this read, so an unreadable journal is not tried twice.
                    if newest_published.as_ref().is_some_and(|published| {
                        published.device_seq == row.device_seq && published.pub_id == row.pub_id
                    }) {
                        shared_journal = Some(read);
                    }
                    fragmentation
                }
                None => json!({
                    "state": "unknown",
                    "error": format!("generation {} key epoch is unavailable", row.device_seq),
                }),
            },
            (Some(_), _, _) if key_error.is_some() => serde_json::Value::Null,
            _ => json!({"state": "none", "entries": []}),
        };
        // Age describes the published head, including carried PageDb entries,
        // not the latest capture's prospective map or fragmentation counters.
        let page_db_version_ages = match (newest_published.as_ref(), enrollment.as_ref(), store) {
            (Some(row), Some(ks), Some(store)) => {
                match shared_journal.unwrap_or_else(|| self.journal_summary(row, ks)) {
                    Ok(journal) => {
                        let now = page_db_capture_time_ms();
                        let entries = journal
                            .page_map_entries
                            .iter()
                            .map(|entry_id| {
                                let age = status_read(
                                    &mut read_errors,
                                    "page-db death times",
                                    store.page_db_death_times(entry_id),
                                )
                                .and_then(|times| times.values().min().copied())
                                .and_then(|death| now.checked_sub(death))
                                .map(|elapsed| elapsed / 86_400_000);
                                json!({"entryId": entry_id, "oldestDeadPageVersionAgeDays": age})
                            })
                            .collect::<Vec<_>>();
                        json!({"state": "observed", "generation": row.device_seq, "entries": entries})
                    }
                    Err(error) => {
                        json!({"state": "unknown", "error": format!("published staging journal is unavailable: {error:?}")})
                    }
                }
            }
            (Some(_), _, _) if key_error.is_some() => serde_json::Value::Null,
            _ if ever_published.is_none() => json!({"state": "unknown"}),
            _ => json!({"state": "none", "entries": []}),
        };
        let descriptor_rejection = match self
            .store
            .as_ref()
            .map(engram_store::EngramStore::descriptor_rejection_status)
        {
            None | Some(Ok(None)) => serde_json::Value::Null,
            Some(Ok(Some(rejection))) => descriptor_rejection_json(&rejection),
            Some(Err(error)) => json!({
                "state": "unknown",
                "error": format!("reading durable descriptor rejection: {error}"),
            }),
        };
        // This marker is derived rather than stored so it appears only while
        // a policy transition is pending, disappears when the new policy
        // publishes, and survives a failed recapture without a flag that can
        // be left set.
        let rechunk_reason = match (&latest_row, &newest_published) {
            (Some(newest), Some(published))
                if !newest.published && newest.chunk_policy != published.chunk_policy =>
            {
                Some(format!(
                    "chunk boundary policy changed ({} -> {}); one full re-upload is expected, then dedup resumes",
                    published.chunk_policy.as_str(),
                    newest.chunk_policy.as_str(),
                ))
            }
            _ => None,
        };
        // `None` when the store holds no ledger at all (default stats) or
        // the read failed; only the failure is recorded as a read error.
        let generation_stats: Option<engram_store::GenerationStats> = match store {
            None => Some(Default::default()),
            Some(store) => status_read(
                &mut read_errors,
                "generation stats",
                store.generation_stats(),
            ),
        };
        let published_history = store.and_then(|store| {
            status_read(
                &mut read_errors,
                "published history",
                store.published_history(
                    SATURATION_HISTORY_ROWS.max(engram_core::reference_budget::RATE_WINDOW_SAMPLES),
                ),
            )
        });
        // Saturation and per-entry coverage both need this local manifest.
        // Keep one authenticated decode so a PageDb-scale manifest is not
        // reopened and parsed again for the second view.
        let local_published_manifest = newest_published
            .as_ref()
            .zip(self.keystore.as_ref())
            .zip(enrollment.as_ref())
            .and_then(|((row, kf), ks)| {
                let staging_dir = kf.data_dir().join("staging").join(hex16(&row.pub_id));
                staging_dir.is_dir().then(|| {
                    (
                        row.device_seq,
                        local_generation_manifest_entries(row, kf, ks),
                    )
                })
            });
        let saturation_alarm = saturation_history_status_with_local_manifest(
            published_history.as_ref(),
            generation_stats
                .as_ref()
                .is_some_and(|stats| stats.staged_unpublished >= BACKPRESSURE_CAPTURE_LIMIT),
            self.keystore.as_ref(),
            enrollment.as_ref(),
            local_published_manifest
                .as_ref()
                .map(|(generation, entries)| (*generation, entries)),
        );
        // `None` when the read failed: an unknown capture time must not be
        // fed to the staleness rule as "never captured".
        let last_capture_unix: Option<u64> = match store {
            None => Some(0),
            Some(store) => status_read(
                &mut read_errors,
                "latest capture time",
                store.latest_full_capture_unix(),
            ),
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let staleness = if file_unreadable {
            "keystore_unreadable".to_string()
        } else if plain.is_none() {
            "not_enrolled".to_string()
        } else if let Some(last_capture_unix) = last_capture_unix {
            let i = engram_core::scheduler::SchedulerInputs {
                now_ms: now_unix * 1000,
                on_ac: true,
                network_metered: false,
                metered_upload_optin: false,
                last_full_capture_ms: last_capture_unix * 1000,
                last_any_capture_ms: last_capture_unix * 1000,
                event_trigger_pending: false,
            };
            match engram_core::scheduler::staleness(&i) {
                engram_core::scheduler::Staleness::Fresh => "fresh".to_string(),
                engram_core::scheduler::Staleness::Behind => "behind".to_string(),
                engram_core::scheduler::Staleness::StaleLoud => capture_stale_loud_label(),
            }
        } else {
            "unknown".to_string()
        };
        // Publish staleness stands next to capture staleness rather than
        // folding into it: the two diverge exactly when publication is broken
        // while captures keep running, which is the failure this field exists
        // to make visible. `lastPublishUnix`/`publishAgeSeconds` stay null
        // for a never-published account — absence, not a very large age.
        let last_publish_unix = generation_stats
            .as_ref()
            .and_then(|stats| stats.last_publish_unix);
        let publish_age_secs = last_publish_unix.map(|unix| now_unix.saturating_sub(unix));
        let publish_staleness = if file_unreadable {
            "keystore_unreadable".to_string()
        } else if plain.is_none() {
            "not_enrolled".to_string()
        } else if generation_stats.is_none() {
            "unknown".to_string()
        } else {
            match engram_core::scheduler::publish_staleness(
                now_unix * 1000,
                last_publish_unix.map(|unix| unix * 1000),
            ) {
                engram_core::scheduler::PublishStaleness::NeverPublished => {
                    "never_published".to_string()
                }
                engram_core::scheduler::PublishStaleness::Fresh => "fresh".to_string(),
                engram_core::scheduler::PublishStaleness::Behind => "behind".to_string(),
                engram_core::scheduler::PublishStaleness::StaleLoud => publish_stale_loud_label(),
            }
        };

        // Publish progress, from the same durable rows the health snapshot
        // refresh re-derives: status may read the store, and the answer must
        // agree with the health line an operator just read. The total batch
        // count exists only in the live snapshot (the declaration is not in
        // SQLite), so it overlays when the snapshot tracks the same
        // generation and stays null otherwise.
        let publish_status = match self.durable_publish_progress() {
            Ok(mut progress) => {
                if let Some(progress) = progress.as_mut().filter(|p| p.in_flight) {
                    if let Ok(snap) = self.health_cache.read() {
                        if snap.publish.in_flight && snap.publish.generation == progress.generation
                        {
                            progress.total_batches = snap.publish.total_batches;
                        }
                    }
                }
                publish_metrics_json(&progress.unwrap_or_default(), now_unix)
            }
            Err(error) => json!({
                "state": "unknown",
                "error": error,
            }),
        };

        // Fleet view + excluded entries from live discovery (the same
        // walk backup.run uses — status never invents a catalog).
        let mut fleet = Vec::new();
        // Modules holding databases that no descriptor covers. Reported
        // separately from the fleet list because that list is dominated by
        // scratch directories, and a finding nobody can pick out of 35 rows is
        // the same as no finding.
        let mut unprotected_modules: Vec<serde_json::Value> = Vec::new();
        let mut excluded = Vec::new();
        let mut uncapturable_entry_count = None;
        let mut invalid_descriptor_count = None;
        // Directories whose descriptor named a module that is enrolled from its
        // own directory. Capture passes over them; this is where a reader sees
        // that it did, and why that was safe.
        let mut skipped_descriptor_copies: Vec<serde_json::Value> = Vec::new();
        if let Some(kf) = self.keystore.as_ref() {
            if let Some(data_home) = kf.data_dir().parent() {
                let discovery = fleet::discover(data_home);
                if discovery.error.is_none() {
                    uncapturable_entry_count = Some(0usize);
                    invalid_descriptor_count = Some(0usize);
                }
                for found in discovery.modules {
                    match found {
                        fleet::ModuleCatalog::Enrolled {
                            module_id,
                            data_dir,
                            plan,
                        } => {
                            let config_home = config::config_home();
                            let roots = engram_core::staging::CaptureRoots::new(
                                &data_dir,
                                config_home.as_deref(),
                            );
                            let absent_excluded = roots.absent_excluded_sources(&plan).ok();
                            for (entry_id, exclusion) in &plan.excluded {
                                let mut entry = json!({
                                    "entryId": entry_id,
                                    "class": format!("{:?}", exclusion.class),
                                    "reason": exclusion.reason,
                                });
                                if exclusion.class == engram_core::catalog::Class::Excluded {
                                    entry["pathPresent"] =
                                        json!(absent_excluded.as_ref().map(|absent| {
                                            !absent
                                                .iter()
                                                .any(|(absent_id, _)| absent_id == entry_id)
                                        }));
                                }
                                excluded.push(entry);
                            }
                            // The included side is ENUMERATED, not counted,
                            // and that symmetry with `excluded` above is the
                            // point.
                            //
                            // Reporting excluded entries per-entry while
                            // reducing included ones to a number made the
                            // surface asymmetrically honest in the wrong
                            // direction: an entry excluded BY CLASS — never
                            // promised, absent by design — was named with its
                            // reason, while an entry that was INCLUDED and
                            // then skipped at capture — a broken promise —
                            // vanished into a count. The surface spoke loudly
                            // about the case that was never promised and
                            // silently about the case that was.
                            //
                            // A count also degrades exactly as the fleet
                            // grows: `entries: 5, capturable: 2` cannot say
                            // WHICH three contribute nothing, while the
                            // excluded side would have named all of its own.
                            // It reads fine at one module and gets worse with
                            // every descriptor that declares a mix.
                            //
                            // `capturable` stays as the at-a-glance
                            // discriminator; `plannedEntries` carries the
                            // detail a reader needs to act.
                            let planned = plan
                                .include
                                .iter()
                                .map(|entry| {
                                    json!({
                                        "entryId": entry.entry_id,
                                        "mechanism": format!("{:?}", entry.mechanism),
                                        "capturable": entry.mechanism.is_implemented(),
                                        "empty": declared_store_is_empty(&data_dir, entry),
                                    })
                                })
                                .collect::<Vec<_>>();
                            let capturable = plan
                                .include
                                .iter()
                                .filter(|entry| entry.mechanism.is_implemented())
                                .count();
                            if let Some(count) = uncapturable_entry_count.as_mut() {
                                *count += plan.include.len() - capturable;
                            }
                            fleet.push(json!({
                                "module": module_id,
                                "status": "enrolled",
                                "entries": plan.include.len(),
                                "capturable": capturable,
                                "plannedEntries": planned,
                            }));
                        }
                        fleet::ModuleCatalog::NotEnrolled { module_id, stores } => {
                            if module_id != "engram" {
                                // A module holding databases with no descriptor is
                                // unprotected data; one holding none is scratch. The
                                // count is what separates them, and reporting the
                                // undifferentiated list is how both a 1.2 GB
                                // write-ahead log and a credential vault stayed
                                // unbacked while this surface read healthy.
                                if stores > 0 {
                                    unprotected_modules.push(json!({
                                        "module": module_id.clone(),
                                        "stores": stores,
                                    }));
                                }
                                fleet.push(json!({
                                    "module": module_id,
                                    "status": "not_enrolled",
                                    "stores": stores,
                                }));
                            }
                        }
                        fleet::ModuleCatalog::Invalid {
                            module_id, error, ..
                        } => {
                            if let Some(count) = invalid_descriptor_count.as_mut() {
                                *count += 1;
                            }
                            fleet.push(json!({
                                "module": module_id, "status": "invalid", "error": error,
                            }));
                        }
                        fleet::ModuleCatalog::SkippedCopy {
                            directory,
                            claimed_module_id,
                            reason,
                        } => {
                            // Deliberately NOT counted in `invalidDescriptors`:
                            // that count is what a reader checks to learn
                            // whether a module is going uncaptured (carried
                            // forward from an earlier generation), and a skipped
                            // copy leaves nothing uncaptured. It gets its own named
                            // list instead, so "a copy was passed over" cannot
                            // read as either "a module is not being captured" or
                            // "nothing was wrong".
                            skipped_descriptor_copies.push(json!({
                                "directory": directory.clone(),
                                "claimedModule": claimed_module_id.clone(),
                                "reason": reason.clone(),
                            }));
                            fleet.push(json!({
                                "module": directory,
                                "status": "skipped_copy",
                                "claimedModule": claimed_module_id,
                                "reason": reason,
                            }));
                        }
                    }
                }
            }
        }

        let discovery = repos::discover(self.repo_roots());
        let planned = discovery.plan.include.iter().map(|entry| {
            json!({"entryId": entry.entry_id, "mechanism": "Filetree", "capturable": true})
        }).collect::<Vec<_>>();
        let mut skips = discovery.skips.iter().map(|skip| json!({"entryId": skip.entry_id, "cause": skip.cause.as_str(), "reason": skip.reason})).collect::<Vec<_>>();
        if let Some(module) = fleet
            .iter_mut()
            .find(|module| module["module"] == "engram" && module["status"] == "enrolled")
        {
            module["entries"] =
                json!(module["entries"].as_u64().unwrap_or(0) + planned.len() as u64);
            module["capturable"] =
                json!(module["capturable"].as_u64().unwrap_or(0) + planned.len() as u64);
            module["plannedEntries"]
                .as_array_mut()
                .expect("enrolled module entries")
                .extend(planned);
            module["discoverySkips"] = json!(skips);
        } else if !planned.is_empty() {
            fleet.push(json!({"module": "engram", "status": "enrolled", "entries": planned.len(), "capturable": planned.len(), "plannedEntries": planned, "discoverySkips": skips}));
        }
        // Discovery cannot see omissions decided during or after capture. Keep
        // the latest full generation's visible until another one replaces it.
        if let Some(captured) = latest_full_row
            .as_ref()
            .and_then(|row| row.capture_skips.as_ref())
        {
            skips.extend(
                captured
                    .iter()
                    .filter(|skip| {
                        use engram_store::GenerationCaptureSkipCause as Cause;
                        let left_out = repo_problem(skip).is_some()
                            || (skip.cause == Cause::FileUnreadable
                                && skip.entry_id.starts_with("repo/"));
                        (matches!(
                            skip.cause,
                            Cause::ManifestUploadLimit | Cause::RepoOverBackupLimit
                        ) || left_out)
                            && !discovery.skips.iter().any(|now| {
                                (&now.entry_id, now.cause) == (&skip.entry_id, skip.cause)
                            })
                    })
                    .map(repo_budget::skip_json),
            );
        }

        // Readable repo listing next to the skips. The planned id set marks
        // carried entries: an id in the newest manifest but not in the
        // current plan persists from an earlier generation while a fresh
        // capture would not recapture the path now. The manifest root and
        // repo pieces are read once per newest generation; later status calls
        // reuse the cached rows.
        let planned_repo_ids: std::collections::BTreeSet<String> = discovery
            .plan
            .include
            .iter()
            .filter(|entry| {
                !latest_full_row
                    .as_ref()
                    .and_then(|row| row.capture_skips.as_ref())
                    .is_some_and(|skips| {
                        skips.iter().any(|skip| {
                            skip.entry_id == entry.entry_id
                                && skip.cause
                                    == engram_store::GenerationCaptureSkipCause::RepoOverBackupLimit
                        })
                    })
            })
            .map(|entry| entry.entry_id.clone())
            .collect();
        let (repo_repos, repo_summary) = self.cached_repo_backup_repos(
            latest_row.as_ref(),
            self.keystore.as_ref(),
            enrollment.as_ref(),
            &planned_repo_ids,
            &mut read_errors,
        );

        // The capture gauge an operator reads at a glance. Three honest states
        // plus SILENCE: a row older than a couple of cadences means the loop
        // stopped reaching the funnel, which is the state nothing on this box
        // could express while it was in it for eleven hours.
        let capture_failure_gate = self.capture_failure_gate_evaluation();
        let capture_attempt_read = store.map(|store| store.capture_attempt());
        if let Some(Err(error)) = &capture_attempt_read {
            read_errors.push(format!("capture attempt: {error}"));
        }
        let capture_attempt_error = match &capture_attempt_read {
            Some(Err(error)) => Some(json!({
                "state": "unknown",
                "error": format!("reading the capture attempt: {error}"),
            })),
            _ => None,
        };
        let capture_attempt = capture_attempt_read
            .and_then(|read| read.ok().flatten())
            .map(|row| {
                let class = if row.recovered_at.is_some() && row.consecutive_failures == 0 {
                    "recovered"
                } else {
                    row.outcome_code
                        .as_deref()
                        .map(capture_outcome_class)
                        .unwrap_or("ok")
                };
                let standing_cost = capture_standing_cost(&row, capture_failure_gate);
                json!({
                    "class": class,
                    "code": row.outcome_code,
                    "detail": row.detail,
                    "attemptedAt": row.attempted_at,
                    "consecutiveFailures": row.consecutive_failures,
                    // Who started the attempt, next to the streak it belongs to:
                    // "scheduler" means the loop's own cadence, which the capture
                    // ceiling governs; "management" means a human or tool called
                    // backup.run, which the ceiling does not stop; "unknown"
                    // means nobody recorded a caller (a row older than this
                    // field). Without it a streak longer than the ceiling reads
                    // both as a failed gate and as operator traffic, and a reader
                    // cannot tell which.
                    "caller": row.caller.as_str(),
                    "failurePhase": row.failure_phase,
                    "recoveredAt": row.recovered_at,
                    "recoveryReason": row.recovery_reason,
                    // Accumulated cost for the current consecutive-failure streak
                    // remains between attempts. It is never replaced by a zero
                    // that could make an ongoing expensive failure look harmless.
                    "standingCost": standing_cost,
                    // NULL when no run is in flight. Present means a run is
                    // executing NOW and the outcome fields above describe the
                    // PREVIOUS attempt -- without this a reader cannot tell a
                    // stale refusal from a current one, which is exactly how a
                    // successful capture reads as a continuing failure for the
                    // whole length of its upload.
                    "phase": row.phase,
                    "phaseAt": row.phase_at,
                })
            })
            .or(capture_attempt_error);
        // ONE cloud target for the whole status read. Each construction mints
        // a fresh worker token and opens its own connection pool, and this
        // function performs six-plus cloud round trips (account state, the
        // full control chain, GC status, and a per-session status call in each
        // of two loops). Building a target per read made a single status take
        // 193 seconds on a live account — past every operator's patience and
        // most tool timeouts, so the only operator surface went dark exactly
        // when the module was busy enough to be worth inspecting. Sharing the
        // target keeps the reads live (status must report what the cloud
        // actually holds, so none of this may be cached) while paying for the
        // credential once.
        // A cloud status read can write a usage sample or resync the enrollment
        // while minting a token. Serve only local status during restore recovery.
        let recovery_refusal = self.recovery_request_refusal();
        let worker_target_or_reason = enrollment
            .as_ref()
            .filter(|_| recovery_refusal.is_none() && self.backup_account_problem().is_none())
            .map(|ks| self.cloud_worker_target_or_reason(params, ks, self.keystore.as_ref()));
        let disconnected = self.disconnected_backup_problem(None);
        let account_changed =
            disconnected.is_some_and(|(code, _)| code == crate::enrollment::account_change::CODE);
        let worker_target = worker_target_or_reason
            .as_ref()
            .and_then(|result| result.as_ref().ok());
        // Set only when a cloud IS configured and the credential could not
        // be minted; "no cloud configured" stays a plain absence.
        let worker_token_failure: Option<String> = match worker_target_or_reason.as_ref() {
            Some(Err(WorkerTargetUnavailable::MintFailed(error)))
                if !matches!(error, cloud::CloudError::SteppedAside) =>
            {
                Some(format!("{error:?}"))
            }
            _ => None,
        };
        let config_error =
            self.settings
                .error()
                .or_else(|| match worker_target_or_reason.as_ref() {
                    Some(Err(WorkerTargetUnavailable::ConfigInvalid(reason))) => {
                        Some(reason.clone())
                    }
                    _ => None,
                });
        // The one `/state` read of this status call. The gc section below
        // renders from it too, and needs the failure reason when it fails.
        let account_state_read = enrollment
            .as_ref()
            .zip(worker_target.as_ref())
            .map(|(ks, target)| target.get_state(&ks.account_id));
        let published_coverage = newest_published.as_ref().map(|row| {
            match (self.keystore.as_ref(), enrollment.as_ref()) {
                (Some(kf), Some(ks)) => match local_published_manifest
                    .as_ref()
                    .filter(|(generation, _)| *generation == row.device_seq)
                {
                    Some((_, Ok(entries))) => published_manifest_coverage_for_entries(row, entries),
                    _ => published_manifest_coverage(row, kf, ks, worker_target),
                },
                _ => Err(key_error
                    .clone()
                    .unwrap_or_else(|| "local enrollment material is unavailable".to_string())),
            }
        });
        // The keystore flag is authoritative when set; the store flag is the
        // second witness. A failed store read is reported, not read as false.
        let cloud_purged = (!account_changed && plain.as_ref().is_some_and(|ks| ks.cloud_purged))
            || store
                .and_then(|store| {
                    status_read(&mut read_errors, "cloud purge marker", store.cloud_purged())
                })
                .unwrap_or(false);
        // A chain that cannot be read or verified is itself a lifecycle
        // blocker of unknown kind: an empty list would claim no revocation
        // is awaiting rotation, which nothing here has checked.
        let mut lifecycle_blockers = Vec::new();
        let locally_journaled = store.zip(plain.as_ref()).map(|(store, ks)| {
            let mut digests = status_read(&mut read_errors, "declined revokes", store.declined_revokes(ks.account_id)).unwrap_or_default();
            if let Some(journal) = status_read(&mut read_errors, "revoke journal", store.revoke_journal()).flatten().filter(|row| row.account_id == ks.account_id) {
                digests.extend(journal.attempts.iter().map(|wire| *blake3::hash(wire).as_bytes()));
                if journal.capacity_blocked || !journal.decline_rotation {
                    let (code, message) = if journal.capacity_blocked {
                        ("control_chain_full", "Revocation could not finish because the control chain has no ordinary append slots left.")
                    } else {
                        ("revoke_pending", "Retry the unfinished device revocation to finish rotating the backup keys.")
                    };
                    lifecycle_blockers.push(json!({
                        "name": "revoke_pending", "severity": "loud", "code": code,
                        "message": message, "devicePseudonym": hex16(&journal.target),
                    }));
                }
            }
            digests
        }).unwrap_or_default();
        let degraded_rotation = enrollment
            .as_ref()
            .zip(worker_target.as_ref())
            .and_then(|(ks, target)| {
                let chain = target
                    .get_chain(&ks.account_id, 0)
                    .map_err(|error| format!("reading the control chain: {error:?}"))
                    .and_then(|wires| {
                        decode_verified_chain(&wires).map_err(|(code, detail)| {
                            format!("verifying the control chain [{code}]: {detail}")
                        })
                    });
                match chain {
                    Ok(chain) => degraded_rotation_blocker(&chain, &locally_journaled),
                    Err(error) => Some(json!({
                        "name": "lifecycle_state_unknown",
                        "severity": "loud",
                        "message": format!(
                            "the control chain could not be checked for a revocation awaiting key rotation: {error}"
                        ),
                    })),
                }
            });
        lifecycle_blockers.extend(degraded_rotation);
        // If a cloud read failed or was deferred, the blocker fields must read
        // as unknown (null) rather than as an empty list.
        let recovery_cloud_error = recovery_refusal
            .filter(|_| self.cloud_configured(params))
            .map(|(_, reason)| reason);
        let cloud_state_error: Option<String> = config_error
            .clone()
            .or_else(|| recovery_cloud_error.clone())
            .or_else(|| match account_state_read.as_ref() {
                Some(Err(error)) => Some(format!("reading cloud account state: {error:?}")),
                None if key_error.is_some() && self.cloud_configured(params) => key_error.clone(),
                _ => worker_token_failure
                    .as_ref()
                    .map(|detail| format!("worker token unavailable: {detail}")),
            });
        // V3 settles uploads in CAS and has no session outbox or root attestation.
        let settlement_blockers = json!([]);
        let session_blockers = json!({
            "pendingReseedAck": settlement_blockers.clone(),
            "undrainedOutbox": [],
            "forcedRetireEligibility": [],
            "reseedIndexIncomplete": false,
            "reseedIndexMissingAttesters": [],
            "reseedIndexGuidance": serde_json::Value::Null,
            "rootsAttests": [],
            "lastRootsAttest": serde_json::Value::Null,
            "unreadSessions": [],
        });
        let (settlement_blockers, session_blockers) = if cloud_state_error.is_some() {
            (serde_json::Value::Null, serde_json::Value::Null)
        } else {
            (settlement_blockers, session_blockers)
        };

        let gc = match (plain.as_ref(), account_state_read.as_ref()) {
            (Some(keystore), Some(Ok(state))) => gc_status_from_state(
                hex16(&keystore.account_id),
                state,
                crate::backup_app::now_ms(),
            ),
            (Some(keystore), Some(Err(error))) => gc_status_unknown(
                true,
                Some(hex16(&keystore.account_id)),
                Some(format!("{error:?}")),
            ),
            (Some(keystore), None) if worker_token_failure.is_some() => gc_status_unknown(
                true,
                Some(hex16(&keystore.account_id)),
                Some(format!(
                    "worker token unavailable: {}",
                    worker_token_failure.as_deref().unwrap_or("unknown")
                )),
            ),
            (Some(keystore), None) if recovery_cloud_error.is_some() => gc_status_unknown(
                true,
                Some(hex16(&keystore.account_id)),
                recovery_cloud_error,
            ),
            (Some(keystore), None) if key_error.is_some() => gc_status_unknown(
                cloud_state_error.is_some(),
                Some(hex16(&keystore.account_id)),
                cloud_state_error.clone(),
            ),
            _ => gc_status_unknown(false, None, None),
        };

        // Once a published head exists, this object stays anchored to that head
        // while a newer capture is only staged. Per-entry coverage must never move
        // ahead of the generation an operator can actually restore from the cloud.
        let reported_generation = newest_published.as_ref().or(latest_row.as_ref());
        let mut last_generation = reported_generation.map(|row| {
            let skips = row.capture_skips.as_ref().map(|skips| {
                skips
                    .iter()
                    .map(|skip| {
                        json!({
                            "entryId": skip.entry_id,
                            "cause": skip.cause.as_str(),
                            "reason": skip.reason,
                        })
                    })
                    .collect::<Vec<_>>()
            });
            let (entries, entries_error) = match published_coverage.as_ref() {
                Some(Ok(entries)) => (json!(entries), None),
                Some(Err(error)) => (serde_json::Value::Null, Some(error.as_str())),
                None => (
                    serde_json::Value::Null,
                    Some("no generation has been published"),
                ),
            };
            let mut rendered = json!({
                "generation": row.device_seq,
                "published": row.published,
                "capturedUnix": row.created_at,
                // The declared count is retained as an independent cross-check
                // against the rows decoded from the published manifest.
                "entryCount": row.entry_count,
                "entries": entries,
                "entriesError": entries_error,
                // Skips are generation-local runtime facts. NULL means this
                // generation predates the measurement; zero means its completed
                // capture measured no omissions.
                "skippedEntries": row.capture_skips.as_ref().map(|skips| skips.iter().map(|skip| &skip.entry_id).collect::<std::collections::BTreeSet<_>>().len()),
                "skips": skips,
                "newObjects": row.new_objects,
                "newBytes": row.new_bytes,
            });
            rendered[BACKUP_STATUS_REUSED_OBJECTS_PATH[1]] = json!(row.reused_objects);
            rendered
        });
        if let (Some(reason), Some(last_generation)) = (rechunk_reason, last_generation.as_mut()) {
            if let Some(object) = last_generation.as_object_mut() {
                object.insert("rechunkReason".into(), json!(reason));
            }
        }

        let restore_runs = self.restore_run_statuses();
        let mut status = json!({
            // Null, not false, when the keystore could not be read: whether
            // this device is enrolled is then unknown, and `keystoreError`
            // says why.
            "enrolled": if file_unreadable {
                serde_json::Value::Null
            } else {
                json!(plain.is_some())
            },
            "keystoreError": keystore_error,
            "readErrors": read_errors,
            "cloudStateError": cloud_state_error,
            "cloudPurged": cloud_purged,
            "account": plain.as_ref().map(|k| hex16(&k.account_id)),
            "devicePseudonym": plain.as_ref().map(|k| hex16(&k.device_pseudonym)),
            "roster": plain.as_ref().map(roster_status),
            "lastGeneration": last_generation,
            "lastJournal": last_journal_json(latest_row.as_ref().map(|row| LastJournal {
                generation: row.device_seq, pub_id: row.pub_id,
                sizes: last_journal_sizes,
                error: key_error.clone().or_else(|| page_db_fragmentation.get("error").and_then(|error| error.as_str()).map(str::to_owned)),
            }).as_ref()),
            "staleness": staleness,
            "lastPublishUnix": last_publish_unix,
            "publishAgeSeconds": publish_age_secs,
            "publishing": publish_status,
            "publishStaleness": publish_staleness,
            // Modules whose descriptor was rejected and are being carried
            // forward from their last good generation instead of captured.
            // `active` until a capture runs with every descriptor valid.
            "descriptorRejection": descriptor_rejection,
            // Portable entries the newest full generation did not capture because
            // their declared source was absent, with the reason and whether an
            // earlier generation captured a copy. Empty once a generation captures
            // them; null if no generation exists or the newest one has no skip data.
            "absentPortableSources": absent_portable_sources_json(latest_full_row.as_ref()),
            "pageDbFragmentation": page_db_fragmentation,
            "uncapturableEntries": uncapturable_entry_count,
            "captureAttempt": capture_attempt,
            // The scheduler's daily sampled cloud-source backup.verify. Null
            // until the first attempt; a read failure reports the error.
            "lastVerify": match self.store.as_ref().map(|store| {
                store
                    .last_scheduled_verify()
                    .and_then(|last| Ok((last, store.last_run_scheduled_verify()?)))
            }) {
                None => serde_json::Value::Null,
                Some(Ok((last, run))) => last_verify_json(last.as_ref(), run.as_ref()),
                Some(Err(error)) => json!({ "error": error.to_string() }),
            },
            // Pre-restore copies under restore-backups/ and when retention
            // removes each one (null: never removed automatically).
            "preRestoreCopies": self.pre_restore_copies_status(&restore_runs),
            "unconsentedRestoreCopies": self.unconsented_restore_copies_status(&restore_runs),
            "unprotectedModules": unprotected_modules,
            "invalidDescriptors": invalid_descriptor_count,
            "skippedDescriptorCopies": skipped_descriptor_copies,
            "fleet": fleet,
            "repoBackup": {"skips": skips, "repos": repo_repos, "summary": repo_summary},
            "excludedEntries": excluded,
            "gc": gc,
            "saturationAlarm": saturation_alarm,
            "generationClosure": generation_closure_status(
                published_history.as_ref().map(|h| h.recent.as_slice()).unwrap_or_default(),
                latest_row.as_ref(),
            ),
            "settlementBlockers": settlement_blockers,
            "sessionBlockers": session_blockers,
            "storeReady": self.store.is_some(),
            "schemaHead": schema_head,
            "binarySchemaHead": engram_store::EngramStore::binary_schema_head(),
            "lifecycleBlockers": if lifecycle_blockers.is_empty() && key_error.is_some() && cloud_state_error.is_some() {
                serde_json::Value::Null
            } else {
                json!(lifecycle_blockers)
            },
            "stage": {
                "backup": if cloud_purged {
                    "purged_local_only"
                } else {
                    // Asks whether this device has EVER reached the cloud, which is
                    // not the same as whether its newest generation has. Reading
                    // `latest` here reported `enrolled_local_only` on an account
                    // with published generations for the whole duration of every
                    // capture -- on an hourly cadence with multi-hour uploads that
                    // is most of the time, so a cloud-backed account spent most of
                    // its life claiming it had never backed up.
                    match (&plain, ever_published) {
                        (None, _) if file_unreadable => "keystore_unreadable",
                        (None, _) => "not_enrolled",
                        (Some(_), None) => "unknown",
                        (Some(_), Some(true)) => "cloud_backed",
                        (Some(_), Some(false)) => "enrolled_local_only",
                    }
                },
                "resume": match generation_stats.as_ref() {
                    None => "unknown",
                    Some(stats) if stats.staged_unpublished > 0 => "backup.publish",
                    Some(_) => "nothing_to_publish",
                },
            },
        });
        // Page-db entries the newest full generation did not capture because their
        // exclude_tables could not be emptied, each with the refusal and
        // whether its last good copy was carried forward. Empty once a
        // generation captures them; null as for absentPortableSources. Added
        // after the literal above, which is at serde_json's macro recursion
        // limit.
        status["unrecoveredRestoreRuns"] = json!(self
            .unrecovered_restore_runs
            .load(std::sync::atomic::Ordering::Relaxed));
        status["restoreRecoveryFailures"] = self.restore_recovery_failures_json();
        status["refusedTableExclusions"] = refused_table_exclusions_json(latest_full_row.as_ref());
        // Portable entries whose data was there but couldn't be read, reported
        // like absentPortableSources.
        status["unreadablePortableSources"] =
            unreadable_portable_sources_json(latest_full_row.as_ref());
        status["pageDbVersionAges"] = page_db_version_ages;
        status["configError"] = json!(config_error);
        if let Some((code, sentence)) = disconnected {
            status["backupProblem"] = json!({"code": code, "sentence": sentence});
        }
        status["objectReads"] = cloud::object_read_metrics::cumulative_json();
        // The scheduler's last power and network-cost sample, with the
        // provider that produced each value. Reported from memory: a probe
        // here can block for its whole timeout, so status never samples. Null
        // until the scheduler's first tick.
        status["signals"] = self.signals.status_json();
        status["progress"] = self
            .backup_activity
            .snapshot(plain.as_ref().map(|ks| ks.account_id))
            .unwrap_or_else(|| json!({"phase": "idle"}));
        if !file_unreadable && key_error.is_none() {
            if let Some(key) = crate::backup_app::recovery_key_status(plain.as_ref()) {
                status["recoveryKey"] = key;
            }
        }
        status
    }
}
