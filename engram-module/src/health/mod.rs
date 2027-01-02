pub(crate) mod journal_summary;
pub(crate) mod left_out;
pub(crate) mod module_names;
mod problems;
pub(crate) mod repos;
pub(crate) mod status;

pub(crate) use journal_summary::*;
pub(crate) use left_out::*;
pub(crate) use repos::*;
pub(crate) use status::*;

use crate::backup_app::{ACCOUNT_GONE_CODE, ACCOUNT_GONE_SENTENCE, REMOVED_COMPUTER_SENTENCE};
use crate::*;
use cortexkit_causes::Cause;
use engram_module::causes::Observations;
use engram_store::COPIED_COMPUTER_CODE;
use problems::{attempt_cause, specific_cause, BackupProblems};

const HEALTH_DETAIL_LIMIT: usize = 160;
const RECOVERY_RETRY_HEALTH_WINDOW: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Normal post-restart recovery is healthy only inside this monotonic window;
/// beyond it, an unfinished recovery must be visible as a degraded problem.
/// It includes one full five-minute crash wait and time to verify history.
pub(crate) const STARTING_UP_HEALTH_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);
pub(crate) const STARTING_UP_HEALTH_SUMMARY: &str =
    "Starting up: session backup resumes in a few minutes.";

/// The cloud holds a newer backup under this computer's identity that this
/// computer never made. It refuses to back up on top of that one, so that
/// neither history is lost. It keeps refusing until a person steps in.
pub(crate) const COPIED_COMPUTER_SENTENCE: &str = "Another computer is backing up as this one. This happens after moving to a new computer or restoring a copy of the disk.";
/// `COPIED_COMPUTER_CODE` from the step that uploads.
const COPIED_UPLOAD_CODE: &str = "publish_cloud_equivocation_detected";

// Declaration order is display order, not the precedence for classifying a session.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SessionBackupPhase {
    WaitingForPreviousLease,
    VerifyingHistory,
    RetryingRecovery,
    Uploading,
    FinishingRecovery,
    RenewalOverdue,
    RenewalError,
    UploadError,
    ReplacementReadback,
    ReplacementUnavailable,
    Parked,
    WaitingForWorker,
    WaitingForRoom,
}

impl SessionBackupPhase {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::WaitingForPreviousLease => {
                ("waiting for the previous lease to expire", "lease wait")
            }
            Self::VerifyingHistory => ("verifying history", "verifying history"),
            Self::RetryingRecovery => ("retrying lease recovery", "recovery retry"),
            Self::Uploading => ("uploading", "uploading"),
            Self::FinishingRecovery => ("finishing recovery", "recovering"),
            Self::RenewalOverdue => ("past the lease renewal deadline", "renewal overdue"),
            Self::RenewalError => ("with a lease renewal error", "renewal error"),
            Self::UploadError => ("with an upload error", "upload error"),
            Self::ReplacementReadback => (
                "whose new backup could not be read back and matched to local records",
                "replacement read-back failed",
            ),
            Self::ReplacementUnavailable => (
                "waiting for the backup service to answer a read-back",
                "replacement read-back unavailable",
            ),
            Self::Parked => (
                "with a failed history check; new messages there aren't saved for moves and backup",
                "failed check",
            ),
            Self::WaitingForWorker => (
                "waiting for an update of the backup service; new messages there aren't saved for moves and backup",
                "waiting for the service",
            ),
            Self::WaitingForRoom => (
                "waiting for credit or free space in cloud backup",
                "waiting for space",
            ),
        }
    }
}

impl SessionBackupStatus {
    fn is_parked(&self, id: &[u8; 16]) -> bool {
        matches!(self.blocked.get(id), Some(SessionBackupBlocker::Parked))
    }

    fn phases(
        &self,
        progress: &crate::state::SessionProgressHealth,
        retry_expired: impl Fn(&[u8; 16]) -> bool,
    ) -> std::collections::BTreeMap<SessionBackupPhase, usize> {
        use SessionBackupPhase::*;

        let now = crate::session_runtime::session_wait_now_ms();
        let readback_unavailable = |id: &[u8; 16]| {
            progress
                .replacement_readback_retries
                .get(id)
                .is_some_and(|retry| {
                    now.saturating_sub(retry.since)
                        >= RECOVERY_RETRY_HEALTH_WINDOW.as_millis() as u64
                })
        };

        let sessions: std::collections::BTreeSet<_> = progress
            .previous_lease_waits
            .iter()
            .chain(progress.verifying.keys())
            .chain(progress.uploading.keys())
            .chain(&progress.renewal_errors)
            .chain(progress.recovery_retries.keys())
            .chain(
                progress
                    .replacement_readback_retries
                    .keys()
                    .filter(|id| readback_unavailable(id)),
            )
            .chain(progress.upload_errors.keys())
            .chain(progress.waiting_for_room.keys())
            .chain(self.blocked.keys())
            .collect();
        let mut phases = std::collections::BTreeMap::new();
        for id in sessions {
            if self.held_elsewhere.contains(id)
                || progress.held_elsewhere.contains(id)
                || self.not_backed_up.contains_key(id)
            {
                continue;
            }
            // Count each session once. An upload in progress does not erase a
            // failure from a previous pass until the new pass succeeds.
            let phase = if progress.previous_lease_waits.contains(id) {
                WaitingForPreviousLease
            } else if progress.waiting_for_room.contains_key(id) {
                // It is verified again and again meanwhile.
                WaitingForRoom
            } else if progress.verifying.contains_key(id) {
                VerifyingHistory
            } else if matches!(
                self.blocked.get(id),
                Some(SessionBackupBlocker::ReplacementReadback)
            ) {
                ReplacementReadback
            } else if readback_unavailable(id) {
                ReplacementUnavailable
            } else if self.is_parked(id) {
                // Its last attempt also left an error that says less.
                Parked
            } else if progress.waiting_for_worker.contains(id) && retry_expired(id) {
                WaitingForWorker
            } else if progress.upload_errors.contains_key(id) {
                UploadError
            } else if progress.renewal_errors.contains(id) || retry_expired(id) {
                RenewalError
            } else if progress.recovery_retries.contains_key(id) {
                RetryingRecovery
            } else if let Some(blocker) = self.blocked.get(id) {
                match blocker {
                    SessionBackupBlocker::WriterDeferred => FinishingRecovery,
                    SessionBackupBlocker::RenewalOverdue => RenewalOverdue,
                    SessionBackupBlocker::ReplacementReadback => ReplacementReadback,
                    SessionBackupBlocker::Parked => Parked,
                }
            } else {
                Uploading
            };
            *phases.entry(phase).or_default() += 1;
        }
        phases
    }
}

fn session_phase_detail(snap: &HealthSnapshot) -> String {
    let mut full = Vec::new();
    let mut compact = Vec::new();
    for (phase, count) in &snap.session_phases {
        let (detail, short) = phase.labels();
        let noun = if *count == 1 { "session" } else { "sessions" };
        full.push(format!("{count} {noun} {detail}."));
        compact.push(format!("{count} {short}"));
    }
    if snap.session_backup.lease_read_failed {
        full.push("Session lease status could not be read.".into());
        compact.push("lease status unreadable".into());
    }
    let not_backed_up = &snap.session_backup.not_backed_up;
    if !not_backed_up.is_empty() {
        let count = not_backed_up.len();
        let older = not_backed_up.values().filter(|&&older| older).count();
        full.push(format!("Chats not currently backed up: {count}."));
        compact.push(format!("{count} not backed up"));
        if older > 0 {
            full.push(format!(
                "Chats with an older copy still in backup: {older}."
            ));
            compact.push(format!("{older} with older copies in backup"));
        }
    }
    let full = full.join(" ");
    if full.chars().count() > HEALTH_DETAIL_LIMIT {
        format!("Sessions: {}.", compact.join("; "))
    } else {
        full
    }
}

/// Last-known publication progress, served on the health lane and
/// `backup.status`. `in_flight` means exactly one thing: a durable
/// reservation exists for a staged generation that has not published and
/// that reservation has not lapsed — the state a supervisor cut would
/// interrupt, and the state a restarted publish resumes from. The batch
/// counts come from the publish loop's durable transition events (claim
/// batch persisted, per-batch upload marker recorded) and from the
/// scheduler/store refresh re-reading those same rows, so a crashed publish
/// is re-derived after restart instead of frozen at its last event.
/// `total_batches` is knowable only to the running loop (the declaration is
/// not in SQLite), so a refresh-derived value leaves it `None` rather than
/// inventing a denominator.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublishHealth {
    pub(crate) in_flight: bool,
    pub(crate) generation: Option<u64>,
    pub(crate) claimed_batches: u64,
    pub(crate) uploaded_batches: u64,
    pub(crate) total_batches: Option<u64>,
    /// Unix milliseconds, the same clock the reservation row stores.
    pub(crate) reservation_expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublishFailure {
    #[serde(skip)]
    pub(crate) generation_seq: u64,
    pub(crate) code: String,
    /// Unix seconds when the attempt returned a failure.
    pub(crate) at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) used_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) quota_bytes: Option<u64>,
    /// When a draining backup wipe reopens backups, in Unix milliseconds.
    /// Held only in memory: the next attempt reports it again after restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ready_at_ms: Option<u64>,
}

impl PublishFailure {
    fn is_unreadable_staging(&self) -> bool {
        self.code == "staging_missing"
    }

    /// Whether the upload found a backup that another computer made under this
    /// one's entry. Only `end_copied_state` ends that.
    fn is_of_a_copy(&self) -> bool {
        self.code == COPIED_UPLOAD_CODE
    }
}

const STORE_REFRESH_FAILURE_LIMIT: std::time::Duration = std::time::Duration::from_secs(10 * 60);

#[derive(Clone)]
pub(crate) struct StoreRefreshFailure {
    first_failed_at: tokio::time::Instant,
    last_failed_at: tokio::time::Instant,
    detail: String,
}

/// Last-known module state served on the health lane. The supervisor's
/// health probe has a 5s deadline and runs while long operations hold the
/// store, so the health path must NEVER touch SQLite, the keystore file,
/// or config on disk (a busy-but-alive module must read degraded-at-worst,
/// never unresponsive). The cache refreshes at startup, after every run,
/// and on scheduler ticks — all off the probe path.
#[derive(Default, Clone)]
pub(crate) struct HealthSnapshot {
    pub(crate) account_id: Option<[u8; 16]>,
    pub(crate) device: Option<[u8; 16]>,
    /// The account lists no other computer than this one.
    pub(crate) only_computer: bool,
    pub(crate) backup_pause: Option<engram_store::BackupPause>,
    pub(crate) last_journal: Option<LastJournal>,
    pub(crate) session_history_errors: std::collections::BTreeMap<[u8; 16], String>,
    pub(crate) session_backup: SessionBackupStatus,
    pub(crate) session_phases: std::collections::BTreeMap<SessionBackupPhase, usize>,
    /// The fault of this computer's proxy or clock that kept a session's upload
    /// from the cloud.
    pub(crate) session_upload_fault: Option<crate::https::LocalFault>,
    pub(crate) local_sessions_only: bool,
    pub(crate) local_only_enrollment: bool,
    pub(crate) enrolled: bool,
    /// Set when a keystore file exists but could not be read at the last
    /// refresh. `enrolled` is then false only because no enrollment could be
    /// loaded, and health reports an unreadable keystore rather than no setup.
    pub(crate) keystore_error: Option<String>,
    pub(crate) missing_recovery_key: bool,
    pub(crate) recovery_health: Option<crate::enrollment::recovery_renewal::RecoveryHealth>,
    /// Moving a format-1 recovery copy to the vault's recovery key: waiting,
    /// ready or declined.
    pub(crate) recovery_move_health: Option<String>,
    pub(crate) keys_out_of_date: bool,
    /// A computer that never finished joining is still on the account's list.
    pub(crate) unfinished_join: Option<String>,
    /// The backup account doesn't exist any more.
    pub(crate) account_gone: bool,
    pub(crate) account_changed: Option<crate::enrollment::account_change::Problem>,
    /// A computer was removed, and the backup keys haven't changed since.
    pub(crate) key_change_owed: Option<crate::enrollment::key_change::OwedKeyChange>,
    pub(crate) staged: u64,
    pub(crate) staged_unpublished: u64,
    pub(crate) last_published: Option<u64>,
    /// Unix seconds of the last COMPLETED publication of a full backup, from the
    /// same store read as the counts above. `None` means none has ever reached
    /// the cloud — absence, not a very large age. Capture freshness and
    /// publish freshness diverge exactly when publication is broken while
    /// captures keep running, so the health lane tracks both.
    pub(crate) last_publish_unix: Option<u64>,
    /// Whether staged-generation backpressure is holding captures. Derived at
    /// refresh time so the probe can report it without a store read.
    pub(crate) capture_halted: bool,
    /// The durable streak is diagnostic only. Whether it actually closes the
    /// capture gate comes from CaptureFailureGateEvaluation.
    pub(crate) capture_failure_count: u64,
    pub(crate) capture_failure_streak_started_at: Option<u64>,
    /// The latest capture attempt's outcome code (`None` for a success or no
    /// attempt yet). The health probe needs it to tell whether the streak above
    /// can close the gate at all, and to say when the loop is idle.
    pub(crate) capture_outcome_code: Option<String>,
    /// Set while the latest full backup wasn't started for lack of disk space:
    /// the sentence with the numbers, which has no path in it.
    pub(crate) disk_space_refusal: Option<String>,
    /// When this snapshot was computed. Because the cache refreshes only
    /// when a run RETURNS, every field above is frozen for the whole
    /// duration of a long publish — a multi-hour upload leaves
    /// `last_published` and `staged_unpublished` reading their pre-run
    /// values. Reporting the age lets a reader see that the numbers are
    /// old instead of mistaking them for current, without the probe
    /// touching the store. `None` before the first refresh.
    pub(crate) computed_at: Option<std::time::Instant>,
    pub(crate) store_refresh_failure: Option<StoreRefreshFailure>,
    /// Publish progress. Unlike the counters above this one DOES advance
    /// during a run: the publish loop folds each durable transition in as
    /// it happens, which is precisely when the pre-run counters are frozen
    /// and the operator asking "is a restart safe" has no other answer.
    pub(crate) publish: PublishHealth,
    pub(crate) upload_lapses: keystore::UploadLapses,
    /// A failed attempt can leave a live reservation without an active upload.
    /// Cleared by later loop progress or a completed publication, not by refresh.
    pub(crate) last_publish_failure: Option<PublishFailure>,
    pub(crate) last_staged_retirement: Option<crate::publication::recovery::StagedRetirement>,
    /// The newest scheduled cloud restorability check, of any outcome.
    pub(crate) last_verify: Option<engram_store::ScheduledVerifyRow>,
    /// The newest scheduled check that actually ran (not skipped).
    pub(crate) last_verify_run: Option<engram_store::ScheduledVerifyRow>,
    /// Modules (id, rejection reason) whose descriptor was rejected and that
    /// are being carried forward instead of captured. Empty unless the durable
    /// descriptor rejection is active; any entry degrades health.
    pub(crate) descriptor_rejections: Vec<(String, String)>,
    /// Portable entries the newest generation did not capture because their
    /// source was absent. A missing source degrades health when the newest
    /// generation must carry forward an earlier good copy.
    pub(crate) absent_sources: Vec<AbsentPortableSourceMetric>,
    /// Page-db entries (id, reason) the newest generation did not capture
    /// because their `exclude_tables` could not be emptied in the snapshot;
    /// their last good copy stands in, so new writes are not backed up. Any
    /// entry degrades health.
    pub(crate) refused_exclusions: Vec<(String, String)>,
    pub(crate) over_limit: OverLimit,
    /// Listed project folders that are missing from it for another reason.
    pub(crate) repo_root_skips: Vec<engram_store::GenerationCaptureSkip>,
    pub(crate) plain_file_skips: Vec<(String, String)>,
    pub(crate) left_out: LeftOut,
}

impl HealthSnapshot {
    /// This computer stopped backing up because another one uses its entry.
    fn stopped_as_a_copy(&self) -> bool {
        self.copied_computer()
            || self
                .last_publish_failure
                .as_ref()
                .is_some_and(PublishFailure::is_of_a_copy)
    }

    /// The latest capture stopped at a backup that another computer made under
    /// this one's identity.
    fn copied_computer(&self) -> bool {
        self.capture_outcome_code.as_deref() == Some(COPIED_COMPUTER_CODE)
    }
}

#[derive(Clone)]
pub(crate) struct AbsentPortableSourceMetric {
    pub(crate) entry_id: String,
    pub(crate) reason: String,
    pub(crate) ever_captured: bool,
}

#[derive(Clone)]
pub(crate) struct LastJournal {
    pub(crate) generation: u64,
    pub(crate) pub_id: [u8; 16],
    pub(crate) sizes: Option<engram_core::staging::JournalSizes>,
    pub(crate) error: Option<String>,
}

pub(crate) fn journal_size_warning(sizes: Option<engram_core::staging::JournalSizes>) -> bool {
    sizes.is_some_and(|sizes| {
        sizes.plaintext_bytes > engram_core::envelope::STAGING_JOURNAL_PLAINTEXT_CAP / 2
    })
}

/// `backup.status.descriptorRejection`: the durable record of captures that
/// met a rejected module descriptor. `active` while the newest generation was
/// captured with those modules carried forward (or none has been captured
/// since the rejection); `resolved` once a capture ran with every descriptor
/// valid. The record is kept after resolution so the history stays readable.
pub(crate) fn descriptor_rejection_json(
    rejection: &engram_store::DescriptorRejectionStatus,
) -> serde_json::Value {
    json!({
        "state": if rejection.active() { "active" } else { "resolved" },
        "count": rejection.count,
        "lastRejectedUnix": rejection.last_rejected_at,
        "lastRejectedGeneration": rejection.rejected_generation,
        "newestGeneration": rejection.newest_generation,
        "modules": rejection.modules.iter().map(|module| json!({
            "module": module.module_id,
            "reason": module.reason,
        })).collect::<Vec<_>>(),
    })
}

/// The newest generation's `portable_source_absent` skips as
/// `[{entryId, reason}]`, or null when the generation records no skips.
pub(crate) fn absent_portable_sources_json(
    row: Option<&engram_store::GenerationRow>,
) -> serde_json::Value {
    match row.and_then(|row| row.capture_skips.as_ref()) {
        None => serde_json::Value::Null,
        Some(skips) => json!(absent_portable_sources(skips)
            .into_iter()
            .map(|source| json!({
                "entryId": source.entry_id,
                "reason": source.reason,
                "everCaptured": source.ever_captured,
            }))
            .collect::<Vec<_>>()),
    }
}

/// The reason distinguishes a source with no earlier captured copy from one
/// whose last captured copy is being carried forward.
pub(crate) fn absent_source_ever_captured(reason: &str) -> bool {
    !reason.contains("holds no copy") && !reason.contains("no earlier generation holds a copy")
}

/// Returns each skip caused by an absent portable source, including whether an
/// earlier generation captured a copy.
pub(crate) fn absent_portable_sources(
    skips: &[engram_store::GenerationCaptureSkip],
) -> Vec<AbsentPortableSourceMetric> {
    skips_with_cause(
        skips,
        engram_store::GenerationCaptureSkipCause::PortableSourceAbsent,
    )
    .into_iter()
    .map(|(entry_id, reason)| AbsentPortableSourceMetric {
        entry_id,
        ever_captured: absent_source_ever_captured(&reason),
        reason,
    })
    .collect()
}

pub(crate) fn absent_sources_degrade_health(sources: &[AbsentPortableSourceMetric]) -> bool {
    sources.iter().any(|source| source.ever_captured)
}

/// The newest generation's `page_db_exclusion_refused` skips as
/// `[{entryId, reason}]`, or null when the generation records no skips.
pub(crate) fn refused_table_exclusions_json(
    row: Option<&engram_store::GenerationRow>,
) -> serde_json::Value {
    match row.and_then(|row| row.capture_skips.as_ref()) {
        None => serde_json::Value::Null,
        Some(skips) => json!(refused_table_exclusions(skips)
            .into_iter()
            .map(|(entry_id, reason)| json!({"entryId": entry_id, "reason": reason}))
            .collect::<Vec<_>>()),
    }
}

/// (entry id, reason) for every skip that records a page-db entry whose
/// `exclude_tables` could not be emptied in the captured snapshot.
pub(crate) fn refused_table_exclusions(
    skips: &[engram_store::GenerationCaptureSkip],
) -> Vec<(String, String)> {
    skips_with_cause(
        skips,
        engram_store::GenerationCaptureSkipCause::PageDbExclusionRefused,
    )
}

pub(crate) fn skips_with_cause(
    skips: &[engram_store::GenerationCaptureSkip],
    cause: engram_store::GenerationCaptureSkipCause,
) -> Vec<(String, String)> {
    skips
        .iter()
        .filter(|skip| skip.cause == cause)
        .map(|skip| (skip.entry_id.clone(), skip.reason.clone()))
        .collect()
}

pub(crate) fn last_journal_json(observation: Option<&LastJournal>) -> serde_json::Value {
    observation
        .map(|last| {
            json!({
                "generation": last.generation,
                "state": if last.sizes.is_some() { "observed" } else { "unknown" },
                "plaintextBytes": last.sizes.map(|sizes| sizes.plaintext_bytes),
                "sealedBytes": last.sizes.map(|sizes| sizes.sealed_bytes),
                "plaintextCapBytes": engram_core::envelope::STAGING_JOURNAL_PLAINTEXT_CAP,
                "warning": last.sizes.map(|sizes| journal_size_warning(Some(sizes))),
                "error": last.error,
            })
        })
        .unwrap_or(serde_json::Value::Null)
}

/// A recorded scheduled check as `backup.status` and the health metrics show it.
pub(crate) fn scheduled_verify_json(row: &engram_store::ScheduledVerifyRow) -> serde_json::Value {
    json!({
        "attemptedUnix": row.attempted_at,
        "outcome": row.outcome.as_str(),
        "generation": row.generation,
        "source": row.source,
        "scope": row.scope,
        "objectsChecked": row.objects_checked,
        "encodings": row.encodings_json.as_deref()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok()),
        "failureCount": row.failure_count,
        "failures": row
            .failures_json
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok()),
        "skipReason": row.skip_reason,
    })
}

/// `lastVerify`: the newest scheduled check. When that attempt was skipped,
/// the newest check that actually ran rides along as `lastRun`, so a skip
/// never hides an earlier failure.
pub(crate) fn last_verify_json(
    last_attempt: Option<&engram_store::ScheduledVerifyRow>,
    last_run: Option<&engram_store::ScheduledVerifyRow>,
) -> serde_json::Value {
    let Some(last_attempt) = last_attempt else {
        return serde_json::Value::Null;
    };
    let mut rendered = scheduled_verify_json(last_attempt);
    if last_attempt.outcome == engram_store::ScheduledVerifyOutcome::Skipped {
        rendered["lastRun"] = last_run.map_or(serde_json::Value::Null, scheduled_verify_json);
    }
    rendered
}

/// An inconclusive check still needs attention, but a skipped check does not
/// clear a previous failure or make an offline laptop degraded.
pub(crate) fn scheduled_verify_degraded(
    last_run: Option<&engram_store::ScheduledVerifyRow>,
) -> bool {
    scheduled_verify_cause(last_run).is_some()
}

fn scheduled_verify_cause(
    last_run: Option<&engram_store::ScheduledVerifyRow>,
) -> Option<&'static str> {
    use engram_store::ScheduledVerifyOutcome as Outcome;
    match last_run?.outcome {
        Outcome::Failed => Some("backup_verification_failed"),
        Outcome::Inconclusive => Some("backup_verification_inconclusive"),
        Outcome::Unknown => Some("backup_verification_unknown"),
        _ => None,
    }
}

/// One whole, human-readable unit keeps the fleet summary easy to scan.
pub(crate) fn health_age_short(age_secs: u64) -> String {
    const DAY_SECS: u64 = 24 * 60 * 60;
    const HOUR_SECS: u64 = 60 * 60;
    let (count, unit) = if age_secs >= DAY_SECS {
        (age_secs / DAY_SECS, "day")
    } else if age_secs >= HOUR_SECS {
        (age_secs / HOUR_SECS, "hour")
    } else if age_secs >= 60 {
        (age_secs / 60, "minute")
    } else {
        return "less than a minute".into();
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// How long until something happens, in one whole unit. Rounded up, because a
/// person who comes back after the named time must not find it still pending.
pub(crate) fn time_left_short(left_ms: u64) -> String {
    let minutes = left_ms.div_ceil(60_000).max(1);
    let hours = minutes.div_ceil(60);
    let (count, unit) = if minutes < 60 {
        (minutes, "minute")
    } else if hours < 24 {
        (hours, "hour")
    } else {
        (hours.div_ceil(24), "day")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// Probe-time observations enrich the cached backup snapshot without any I/O.
pub(crate) struct HealthDetailSnapshot<'a> {
    pub(crate) backup: &'a HealthSnapshot,
    pub(crate) now_unix: u64,
    pub(crate) readiness_refused: bool,
    pub(crate) catalog_write_failed: bool,
    pub(crate) capture_failure_halted: Option<bool>,
}

/// A health condition keeps its detailed operator wording beside the wording
/// that is safe to show without exposing paths, module ids, or internal codes.
struct HealthReason {
    detail: String,
    summary: Option<String>,
    names: Names,
    /// Said right after `detail` if the text ends there.
    ending: &'static str,
}

/// Which project folder or file a reason names, if any.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Names {
    #[default]
    NoFolder,
    /// One that didn't fit into the backup.
    FolderOverLimit,
    /// One that is missing from the backup for another reason.
    OtherFolder,
}

impl HealthReason {
    fn plain(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            detail: text.clone(),
            summary: Some(text),
            names: Names::NoFolder,
            ending: "",
        }
    }

    fn operator(detail: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            summary: Some(summary.into()),
            names: Names::NoFolder,
            ending: "",
        }
    }

    fn informational(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            summary: None,
            names: Names::NoFolder,
            ending: "",
        }
    }
}

struct HealthText {
    detail: String,
    /// `detail` names exactly one project folder or file, and that one didn't
    /// fit into the backup. It is the first of them.
    names_one_over_limit: bool,
    summary_reasons: Vec<String>,
}

pub(crate) const REPO_LIMIT_HEALTH_SUMMARY: &str =
    "A project folder wasn't backed up, because there is more data here than one backup can hold; the rest of the backup is fine.";
pub(crate) const REPO_ROOT_UNREADABLE_HEALTH_SUMMARY: &str =
    "A project folder couldn't be checked; the rest of the backup continued.";
pub(crate) const SESSION_UPLOAD_HEALTH_SUMMARY: &str = "A session upload failed.";
const SESSION_RENEWAL_HEALTH_SUMMARY: &str = "A session lease renewal failed.";
const SESSION_RENEWAL_OVERDUE_HEALTH_SUMMARY: &str = "A session lease renewal is overdue.";

/// Remove wire-forbidden punctuation and controls before bounding the summary.
/// Internal sentence boundaries become clauses so the result is one sentence.
/// Texts whose wording is fixed keep their sentences.
fn clean_health_summary_text(text: &str) -> String {
    let fixed = [
        backup_app::METERED_SENTENCE,
        COPIED_COMPUTER_SENTENCE,
        ACCOUNT_GONE_SENTENCE,
        crate::enrollment::recovery_renewal::NO_LOCAL_KEY_SENTENCE,
        crate::enrollment::recovery_renewal::WRONG_LOCK_SENTENCE,
        // The end of the sentence depends on who has to act.
        "the backup keys haven't changed yet. ",
    ]
    .map(|sentence| sentence.trim_end_matches('.'));
    let mut filtered = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '{' | '}' | '[' | ']' | '`' => {}
            character if character.is_control() => filtered.push(' '),
            character => filtered.push(character),
        }
    }
    let joined = filtered
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(". ", "; ");
    fixed
        .iter()
        .fold(joined, |text, sentence| {
            text.replace(&sentence.replace(". ", "; "), sentence)
        })
        .trim_end_matches('.')
        .trim_end()
        .to_owned()
}

/// Fit one plain sentence into subc's Unicode-scalar limit without cutting a
/// word. The fixed fallback also covers a single overlong unbroken token.
pub(crate) fn health_summary_sentence(text: &str) -> String {
    const FALLBACK: &str = "Backup needs attention.";

    let text = clean_health_summary_text(text);
    if text.is_empty() {
        return FALLBACK.into();
    }
    if text.chars().count() < subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS {
        return format!("{text}.");
    }
    let shortened: String = text
        .chars()
        .take(subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS - 1)
        .collect();
    let Some(end) = shortened.rfind(' ') else {
        return FALLBACK.into();
    };
    let shortened = shortened[..end]
        .trim_end_matches([' ', ';', ',', ':'])
        .trim_end_matches('.');
    if shortened.is_empty() {
        FALLBACK.into()
    } else {
        format!("{shortened}.")
    }
}

pub(crate) fn render_health_summary(reasons: Vec<String>) -> String {
    let mut unique = Vec::new();
    for reason in reasons {
        if !unique.contains(&reason) {
            unique.push(reason);
        }
    }
    let Some(first) = unique.first() else {
        return health_summary_sentence("Backup needs attention");
    };
    let first = clean_health_summary_text(first);
    let hidden = unique.len() - 1;
    let suffix = if hidden == 1 {
        "; and 1 other problem".to_string()
    } else {
        format!("; and {hidden} other problems")
    };
    let candidate = if hidden > 0
        && first.chars().count() + suffix.chars().count()
            < subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS
    {
        first + &suffix
    } else {
        first
    };
    health_summary_sentence(&candidate)
}

fn conversations(count: usize) -> String {
    if count == 1 {
        "1 conversation".into()
    } else {
        format!("{count} conversations")
    }
}

/// The conversations whose history failed its check. Nothing is lost: the
/// program that writes a conversation keeps its own copy.
fn parked_sessions_sentence(count: usize) -> String {
    format!(
        "New messages in {} aren't saved for moves and backup.",
        conversations(count)
    )
}

/// Conversations that this computer has more of than the cloud.
fn waiting_for_worker_sentence(count: usize) -> String {
    format!(
        "New messages in {} aren't saved until the backup service is updated.",
        conversations(count)
    )
}

/// This computer's proxy or clock stops every upload alike, so its fault is what a person has to know,
/// also if another session failed for a different reason.
fn session_upload_sentence(snap: &HealthSnapshot) -> &'static str {
    snap.session_upload_fault
        .map_or(SESSION_UPLOAD_HEALTH_SUMMARY, |fault| fault.message())
}

/// Session errors outrank routine recovery, but serious backup conditions
/// outrank recovery waits. Raw progress adds errors hidden by phase precedence.
fn session_summary_reasons(snap: &HealthSnapshot) -> (Vec<String>, Vec<String>) {
    let mut problems = Vec::new();
    let mut recovery = Vec::new();
    if snap.session_backup.lease_read_failed {
        problems.push("Session lease status could not be read.".into());
    }
    if let Some(count) = snap.session_phases.get(&SessionBackupPhase::Parked) {
        problems.push(parked_sessions_sentence(*count));
    }
    if let Some(count) = snap
        .session_phases
        .get(&SessionBackupPhase::WaitingForWorker)
    {
        problems.push(waiting_for_worker_sentence(*count));
    }
    for (phase, reason) in [
        (
            SessionBackupPhase::UploadError,
            session_upload_sentence(snap),
        ),
        (
            SessionBackupPhase::RenewalError,
            SESSION_RENEWAL_HEALTH_SUMMARY,
        ),
        (
            SessionBackupPhase::RenewalOverdue,
            SESSION_RENEWAL_OVERDUE_HEALTH_SUMMARY,
        ),
    ] {
        if snap.session_phases.contains_key(&phase) {
            problems.push(reason.into());
        }
    }
    for (phase, reason) in [
        (
            SessionBackupPhase::WaitingForPreviousLease,
            "Session backup is waiting for the previous lease to expire.",
        ),
        (
            SessionBackupPhase::VerifyingHistory,
            "Session backup is still verifying history.",
        ),
        (
            SessionBackupPhase::RetryingRecovery,
            "Session backup is retrying lease recovery.",
        ),
        (
            SessionBackupPhase::FinishingRecovery,
            "Session backup is still finishing recovery.",
        ),
    ] {
        if snap.session_phases.contains_key(&phase) {
            recovery.push(reason.into());
        }
    }
    (problems, recovery)
}

struct OverviewHealth {
    account: [u8; 16],
    cloud_configured: bool,
    pause: Option<engram_store::BackupPause>,
}

pub(crate) const WIPE_PENDING_SENTENCE: &str =
    "Cloud backup paused: a backup wipe didn't finish. Start the wipe again to complete it";

pub(crate) fn wipe_draining_sentence(ready_at_ms: Option<u64>, now_ms: u64) -> String {
    match ready_at_ms {
        Some(at) => format!(
            "Cloud backup paused: a backup wipe is finishing; backups resume in {}",
            time_left_short(at.saturating_sub(now_ms))
        ),
        None => "Cloud backup paused: a backup wipe is finishing".into(),
    }
}

/// Whether a staged backup that was refused with `code` can never upload.
/// `keys_out_of_date` here is about the waiting backup's key. An outdated key of
/// this computer has a sentence of its own.
pub(crate) fn needs_fresh_backup(code: &str) -> bool {
    matches!(
        code,
        engram_store::STALE_DEDUP_PLAN_CODE
            | "stale_publication_base"
            | "publish_staging_incompatible"
            | "keys_out_of_date"
    )
}

/// What a failed upload means while backups are paused: nothing retries it then.
pub(crate) fn paused_failure_sentence(code: &str) -> Option<&'static str> {
    if needs_fresh_backup(code) {
        return Some("The waiting backup can't be uploaded any more. Back up everything once");
    }
    matches!(
        code,
        engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE
            | "publish_reservation_expired"
            | "publish_reservation_refresh_failed"
    )
    .then_some("The last upload failed. It is tried again when backups resume")
}

fn publish_failure_sentence(failure: &PublishFailure, now_unix: u64) -> String {
    use engram_core::cloud::v3::refusal::Refusal;

    if let Some(fault) = crate::https::LocalFault::from_code(&failure.code) {
        return fault.message().into();
    }
    match failure.code.as_str() {
        code if code == Refusal::PublishStorageCeilingExceeded.code() => {
            let reason = "Cloud backup is waiting: the storage limit is full";
            match (failure.used_bytes, failure.quota_bytes) {
                (Some(used), Some(quota)) => format!(
                    "{reason} ({:.1} of {:.1} GB used)",
                    used as f64 / 1_000_000_000.0,
                    quota as f64 / 1_000_000_000.0,
                ),
                _ => reason.into(),
            }
        }
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE => {
            wipe_draining_sentence(failure.ready_at_ms, now_unix.saturating_mul(1000))
        }
        engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE => WIPE_PENDING_SENTENCE.into(),
        crate::publication::BACKUP_SERVICE_UPDATE_CODE => {
            crate::publication::BACKUP_SERVICE_UPDATE_SENTENCE.into()
        }
        engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE => {
            "Cloud backup retrying after an upload failed".into()
        }
        "publish_cloud_unreachable" | "publish_cloud_head_read_failed" => {
            "Cloud backup failing: the cloud could not be reached".into()
        }
        crate::https::CERTIFICATE_UNVERIFIED_CODE => {
            crate::https::CERTIFICATE_UNVERIFIED_MESSAGE.into()
        }
        "publish_device_not_enrolled" => REMOVED_COMPUTER_SENTENCE.into(),
        backup_app::PURGED_PUBLISH_CODE => ACCOUNT_GONE_SENTENCE.into(),
        COPIED_UPLOAD_CODE => COPIED_COMPUTER_SENTENCE.into(),
        "publish_cloud_publish_terminal" => {
            "Cloud backup failing: the cloud refused the backup".into()
        }
        "staging_missing" => "Cloud backup failing: local backup files are missing".into(),
        code if needs_fresh_backup(code) => {
            "Cloud backup retrying: a fresh backup is needed".into()
        }
        engram_store::RESERVATION_ENDED_CODE => {
            "Cloud backup starting over: the last upload wasn't finished in time".into()
        }
        "publish_reservation_expired" | "publish_reservation_refresh_failed" => {
            "Cloud backup retrying: the upload reservation expired".into()
        }
        code if code.ends_with("_version_mismatch") => {
            "Cloud backup paused: the backup software needs an update".into()
        }
        _ => "Cloud backup failing: the latest attempt did not complete".into(),
    }
}

pub(crate) fn backup_run_failure_sentence(code: &str, now_unix: u64, publishing: bool) -> String {
    if publishing {
        if code == backup_app::NO_CLOUD_CODE {
            return backup_app::NO_CLOUD_SENTENCE.into();
        }
        return publish_failure_sentence(
            &PublishFailure {
                generation_seq: 0,
                at: now_unix,
                code: code.into(),
                used_bytes: None,
                quota_bytes: None,
                ready_at_ms: None,
            },
            now_unix,
        );
    }
    if let Some(fault) = crate::https::LocalFault::from_code(code) {
        return fault.message().into();
    }
    match code {
        "capture_failed" => "The backup could not finish reading the source data.",
        "store_failed" => "The backup store could not be read or written.",
        "head_page_map_unavailable" => "The latest backup's page map could not be read.",
        "invalid_descriptor" => "The backup catalog is invalid.",
        COPIED_COMPUTER_CODE => COPIED_COMPUTER_SENTENCE,
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE => {
            return wipe_draining_sentence(None, now_unix.saturating_mul(1000))
        }
        engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE => WIPE_PENDING_SENTENCE,
        _ => "Capture failed: the latest attempt did not complete.",
    }
    .into()
}

#[cfg(test)]
pub(crate) fn health_detail(snapshot: &HealthDetailSnapshot<'_>) -> String {
    let publish_reason = snapshot
        .backup
        .last_publish_failure
        .as_ref()
        .map(|failure| publish_failure_sentence(failure, snapshot.now_unix));
    health_text_with_publish_reason(snapshot, publish_reason.as_deref(), None, false, false).detail
}

/// A paused backup needs no room now, so the disk is no reason to worry then.
fn waits_for_disk_space(snap: &HealthSnapshot) -> bool {
    snap.disk_space_refusal.is_some() && snap.backup_pause.is_none()
}

fn health_text_with_publish_reason(
    snapshot: &HealthDetailSnapshot<'_>,
    publish_reason: Option<&str>,
    pause_sentence: Option<&str>,
    metered_hold: bool,
    restore_waits_for_network: bool,
) -> HealthText {
    use engram_core::scheduler::PublishStaleness;
    let snap = snapshot.backup;
    let mut conditions = Vec::new();
    if snapshot.readiness_refused {
        conditions.push(HealthReason::plain("Readiness was refused"));
    }
    if snap.keystore_error.is_some() {
        conditions.push(HealthReason::plain("The backup keystore could not be read"));
    }
    if snap.missing_recovery_key {
        conditions.push(HealthReason::plain("Create your recovery key"));
    }
    // A wrong entry for the recovery key is a problem of its own, added by the caller.
    if let Some(recovery) = snap
        .recovery_health
        .filter(|health| *health != crate::enrollment::recovery_renewal::RecoveryHealth::WrongLock)
    {
        conditions.push(HealthReason::plain(recovery.detail().trim_end_matches('.')));
    }
    if let Some(line) = &snap.recovery_move_health {
        let summary = if line == crate::enrollment::recovery_move::READY_LINE
            || line == crate::enrollment::recovery_move::DECLINED_LINE
        {
            line.clone()
        } else {
            "Backup recovery is waiting for another computer to update.".into()
        };
        conditions.push(HealthReason::operator(line.clone(), summary));
    }
    if let Some(sentence) = &snap.unfinished_join {
        conditions.push(HealthReason::plain(sentence));
    }
    let staleness = engram_core::scheduler::publish_staleness(
        snapshot.now_unix * 1000,
        snap.last_publish_unix.map(|unix| unix * 1000),
    );
    if restore_waits_for_network {
        conditions.push(HealthReason::informational(
            crate::capture::restored_base::METERED_WAIT.trim_end_matches('.'),
        ));
    } else if metered_hold {
        let sentence = backup_app::METERED_SENTENCE.trim_end_matches('.');
        // One or two backups waiting for another network is a normal state, so
        // the summary doesn't count it as a problem.
        let is_a_problem = snap.capture_halted
            || matches!(
                staleness,
                PublishStaleness::Behind | PublishStaleness::StaleLoud
            );
        conditions.push(if is_a_problem {
            HealthReason::plain(sentence)
        } else {
            HealthReason::informational(sentence)
        });
    }
    let backlog_halted = snap.capture_halted && !metered_hold;
    if snapshot.capture_failure_halted == Some(true) && snap.copied_computer() {
        conditions.push(HealthReason::plain(
            COPIED_COMPUTER_SENTENCE.trim_end_matches('.'),
        ));
    } else if backlog_halted || snapshot.capture_failure_halted == Some(true) {
        let reason = match (backlog_halted, snapshot.capture_failure_halted) {
            (true, Some(true)) => {
                "because uploads are backed up and captures keep failing".to_string()
            }
            (true, _) => format!("while {} backups await upload", snap.staged_unpublished),
            _ => format!(
                "after {} consecutive capture failures",
                snap.capture_failure_count
            ),
        };
        conditions.push(HealthReason::plain(format!("Capture halted {reason}")));
    }
    if waits_for_disk_space(snap) {
        let sentence = snap.disk_space_refusal.as_deref().unwrap_or_default();
        conditions.push(HealthReason::plain(sentence.trim_end_matches('.')));
    }
    let age = snap
        .last_publish_unix
        .map(|unix| health_age_short(snapshot.now_unix.saturating_sub(unix)));
    if let Some(reason) = publish_reason {
        conditions.push(HealthReason::plain(reason.trim_end_matches('.')));
    }
    if let Some(sentence) = pause_sentence {
        conditions.push(HealthReason::plain(sentence.trim_end_matches('.')));
    } else if snap.enrolled {
        match staleness {
            PublishStaleness::Behind | PublishStaleness::StaleLoud
                if publish_reason.is_some() || metered_hold =>
            {
                conditions.push(HealthReason::informational(format!(
                    "{} behind",
                    age.as_deref().unwrap_or("falling")
                )));
            }
            PublishStaleness::Behind => conditions.push(HealthReason::plain(format!(
                "Cloud backup {} behind",
                age.as_deref().unwrap_or("is falling")
            ))),
            PublishStaleness::StaleLoud => conditions.push(HealthReason::plain(format!(
                "Cloud backup is stale (last backed up {} ago)",
                age.as_deref().unwrap_or("an unknown time")
            ))),
            _ => {}
        }
    }
    // A held upload keeps its reservation, but nothing is being sent.
    let mut uploading = (snap.publish.in_flight
        && snap.last_publish_failure.is_none()
        && !metered_hold)
        .then(|| {
            let mut progress = snap.publish.generation.map_or_else(
                || "uploading a backup".to_string(),
                |generation| format!("uploading generation {generation}"),
            );
            if let Some(total) = snap.publish.total_batches {
                progress.push_str(&format!(
                    " ({} of {total} batches)",
                    snap.publish.uploaded_batches
                ));
            }
            progress
        });
    if matches!(
        staleness,
        PublishStaleness::Behind | PublishStaleness::StaleLoud
    ) {
        if let Some(progress) = uploading.take() {
            conditions.push(HealthReason::informational(progress));
        }
    }
    if scheduled_verify_degraded(snap.last_verify_run.as_ref()) {
        let row = snap.last_verify_run.as_ref().unwrap();
        conditions.push(HealthReason::plain(match row.outcome {
            engram_store::ScheduledVerifyOutcome::Failed => "Backup verification failed".into(),
            engram_store::ScheduledVerifyOutcome::Inconclusive
                if row.scope.as_deref().is_some_and(|scope| {
                    scope.starts_with("INCONCLUSIVE: cloud_read_error:")
                        || scope.starts_with("ERROR: cloud_read_error:")
                }) =>
            {
                format!(
                    "Daily backup check could not read the cloud ({} ago)",
                    health_age_short(snapshot.now_unix.saturating_sub(row.attempted_at))
                )
            }
            _ => "Backup verification was inconclusive".into(),
        }));
    }
    for (module, _) in &snap.descriptor_rejections {
        conditions.push(HealthReason::operator(
            format!(
                "The backup list of {} was rejected",
                module_names::module_name(module)
            ),
            "A module's backup list was rejected.",
        ));
    }
    if absent_sources_degrade_health(&snap.absent_sources) {
        conditions.push(HealthReason::plain("Portable backup sources are missing"));
    }
    if !snap.refused_exclusions.is_empty() {
        conditions.push(HealthReason::plain("Table exclusions were refused"));
    }
    conditions.extend(snap.left_out.reasons());
    conditions.extend(snap.over_limit.reasons());
    conditions.extend(left_out::repo_reasons(&snap.repo_root_skips));
    if let Some((entry, reason)) = snap.plain_file_skips.first() {
        let label = entry_label(entry);
        let count = snap.plain_file_skips.len();
        let detail = if count == 1 {
            format!("1 file over 2 GB was not backed up: {reason}, in {label}")
        } else {
            format!(
                "{count} files over 2 GB were not backed up: {reason}, in {label}, and {} more",
                count - 1
            )
        };
        conditions.push(HealthReason::operator(
            detail,
            "A file over 2 GB wasn't backed up; the rest of the backup is fine.",
        ));
    }
    if snapshot.catalog_write_failed {
        conditions.push(HealthReason::plain(
            "The backup catalog could not be written",
        ));
    }
    let phases = if snap.local_sessions_only {
        conditions.push(HealthReason::plain("Sessions are saved locally only"));
        String::new()
    } else {
        if !snap.session_history_errors.is_empty() {
            conditions.push(HealthReason::plain("Session backup is blocked"));
        }
        session_phase_detail(snap)
    };
    if journal_size_warning(snap.last_journal.as_ref().and_then(|last| last.sizes)) {
        conditions.push(HealthReason::plain(
            "The backup journal is nearing its size limit",
        ));
    }
    if snap.enrolled && snapshot.capture_failure_halted.is_none() {
        conditions.push(HealthReason::plain(
            "Capture safety checks have not run yet",
        ));
    }
    // A live upload is useful alongside a recency warning, but must not hide
    // a higher-priority fault such as an unreadable keystore.
    if let Some(progress) = uploading {
        conditions.push(HealthReason::informational(progress));
    }
    let summary_reasons = conditions
        .iter()
        .filter_map(|condition| condition.summary.clone())
        .collect();
    if conditions.is_empty() && !phases.is_empty() {
        return HealthText {
            detail: phases,
            names_one_over_limit: false,
            summary_reasons,
        };
    }
    if conditions.is_empty()
        || (conditions.len() == 1
            && snap.publish.in_flight
            && snap.last_publish_failure.is_none()
            && !metered_hold)
    {
        let baseline = if !snap.enrolled {
            "Not set up for cloud backup".to_string()
        } else if let Some(age) = age {
            format!("Backed up {age} ago")
        } else {
            "No cloud backup has completed yet".into()
        };
        conditions.insert(0, HealthReason::informational(baseline));
    }

    // Preserve each session phase even when unrelated conditions make the
    // overview shorten its list of faults.
    let prefix = if phases.is_empty() {
        String::new()
    } else {
        format!("{phases} ")
    };
    let limit = HEALTH_DETAIL_LIMIT.saturating_sub(prefix.chars().count());
    let mut shown = conditions.len().min(2);
    loop {
        let hidden = conditions.len() - shown;
        let suffix = if hidden > 0 {
            format!(", and {hidden} more.")
        } else {
            ".".into()
        };
        let summary = conditions[..shown]
            .iter()
            .map(|condition| condition.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let named: Vec<_> = conditions[..shown]
            .iter()
            .map(|condition| condition.names)
            .filter(|names| *names != Names::NoFolder)
            .collect();
        let names_one_over_limit = named == [Names::FolderOverLimit];
        // The path in this sentence can be long, and half of it explains nothing.
        let is_whole = shown == 1 && names_one_over_limit;
        let fits = |text: &str| is_whole || text.chars().count() + suffix.len() <= limit;
        if fits(&summary) {
            let ending = conditions[shown - 1].ending;
            let ended = summary.clone() + ending;
            return HealthText {
                detail: prefix
                    + if hidden == 0 && fits(&ended) {
                        &ended
                    } else {
                        &summary
                    }
                    + &suffix,
                names_one_over_limit,
                summary_reasons,
            };
        }
        if shown > 1 {
            shown -= 1;
        } else {
            if limit <= suffix.len() {
                return HealthText {
                    detail: phases,
                    names_one_over_limit: false,
                    summary_reasons,
                };
            }
            let shortened: String = summary.chars().take(limit - suffix.len()).collect();
            let end = shortened.rfind(' ').unwrap_or(shortened.len());
            return HealthText {
                detail: prefix + &shortened[..end] + &suffix,
                names_one_over_limit: false,
                summary_reasons,
            };
        }
    }
}

/// Render the failure loop's durable cost and cadence.
///
/// Averages use only attempts whose cost was measured; `measuredAttempts` makes
/// partial coverage explicit. Cadence spans every failure in the streak because
/// it is a property of the scheduler loop. With fewer than two failures, cadence
/// and hourly rates remain absent rather than inventing a configured interval.
pub(crate) fn capture_standing_cost(
    row: &engram_store::CaptureAttemptRow,
    gate: CaptureFailureGateEvaluation,
) -> serde_json::Value {
    let cadence_seconds = row.streak_started_at.and_then(|started_at| {
        let intervals = row.consecutive_failures.checked_sub(1)?;
        (intervals > 0).then(|| row.attempted_at.saturating_sub(started_at) / intervals)
    });
    let average = |total: Option<u64>| {
        total.and_then(|total| (row.measured_attempts > 0).then(|| total / row.measured_attempts))
    };
    let bytes_read_per_attempt = average(row.streak_bytes_read);
    let bytes_written_per_attempt = average(row.streak_bytes_written);
    let hourly_rate = |bytes: Option<u64>| {
        bytes.zip(cadence_seconds).and_then(|(bytes, cadence)| {
            (cadence > 0).then(|| {
                let per_hour = (u128::from(bytes) * 60 * 60) / u128::from(cadence);
                u64::try_from(per_hour).unwrap_or(u64::MAX)
            })
        })
    };
    let state = if row.consecutive_failures >= CAPTURE_FAILURE_CEILING {
        match gate.halted() {
            Some(true) => "halted",
            Some(false) => "retrying",
            None => "not_evaluated",
        }
    } else if row.consecutive_failures > 0 {
        "retrying"
    } else if row.recovered_at.is_some() {
        "recovered"
    } else {
        "idle"
    };
    json!({
        "state": state,
        "failureCeiling": CAPTURE_FAILURE_CEILING,
        "failureGateState": gate.state_name(),
        "failureGateAgeMs": gate.age().map(|age| age.as_millis() as u64),
        "attemptsSinceSuccess": row.consecutive_failures,
        "firstFailureAt": row.streak_started_at,
        "cadenceSeconds": cadence_seconds,
        "measuredAttempts": row.measured_attempts,
        "bytesReadPerAttempt": bytes_read_per_attempt,
        "bytesWrittenPerAttempt": bytes_written_per_attempt,
        "bytesReadPerHour": hourly_rate(bytes_read_per_attempt),
        "bytesWrittenPerHour": hourly_rate(bytes_written_per_attempt),
        "lastAttemptBytesRead": row.last_bytes_read,
        "lastAttemptBytesWritten": row.last_bytes_written,
    })
}

/// How a capture outcome should read on the status surface.
///
/// The default arm fails toward alarm. An unclassified code renders as halted,
/// never as routine: an unknown code reading as routine is precisely the silent
/// failure this classification exists to prevent.
pub(crate) fn capture_outcome_class(code: &str) -> &'static str {
    match code {
        "running" => "running",
        // The loop ran and had nothing to do. Not a refusal; its TIMESTAMP is
        // the live-producer proof that the capture loop is reaching the funnel.
        engram_store::NOTHING_TO_CAPTURE_CODE => "routine",
        engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE => "transient",
        engram_store::TRANSIENT_DEDUP_READ_CODE => "transient",
        // The account is finishing a backup wipe. A capture that got as far as
        // staging publishes once the cloud reopens backups; one that found its
        // head gone never started.
        engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE => "transient",
        // A backup wipe is recorded but not finished; the capture staged
        // locally and publishes once the wipe completes.
        engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE => "transient",
        // The cloud refused reuse of objects it no longer holds; the plan was
        // retired and its stale dedup rows evicted, so the next capture plans
        // without them. It earns no strike, so it cannot close the capture
        // failure gate on the re-capture that repairs it. A sequence that
        // does not converge ends as stale_dedup_plan_degraded, which does.
        engram_store::STALE_DEDUP_PLAN_CODE => "transient",
        // An unfinished upload lost its place in the cloud and starts over.
        engram_store::RESERVATION_ENDED_CODE => "transient",
        // Nothing was started; the next attempt looks at the disk again.
        engram_store::NOT_ENOUGH_DISK_SPACE_CODE => "transient",
        // A caller sent a malformed request. Nothing about the box is wrong.
        "invalid_request" => "caller",
        // Configuration, not failure: the module cannot capture until an
        // operator acts, and it will not start on its own.
        "not_enrolled" | "no_storage" | backup_app::PURGED_PUBLISH_CODE => "unconfigured",
        // Real failures (capture_failed, dedup_map_unreadable,
        // store_unreadable, keystore_unreadable, stale_dedup_plan_degraded and
        // any code not named above): repeated scheduler attempts are bounded
        // and reported as halted until a successful capture or recovery
        // witness clears the circuit.
        _ => "halted",
    }
}

/// Install a refreshed health snapshot without losing publish progress
/// events that arrived while the refresh was reading the store.
pub(crate) fn install_health_refresh(
    cache: &std::sync::RwLock<HealthSnapshot>,
    prior_publish: PublishHealth,
    prior_publish_failure: Option<PublishFailure>,
    mut snapshot: HealthSnapshot,
) {
    if let Ok(mut guard) = cache.write() {
        // Publish events can arrive while SQLite is being read. Keep those newer
        // events rather than replacing them with the earlier durable observation.
        if guard.publish != prior_publish {
            snapshot.publish = guard.publish;
        }
        if guard.last_publish_failure != prior_publish_failure {
            snapshot.last_publish_failure = guard.last_publish_failure.clone();
        }
        snapshot.last_staged_retirement = guard.last_staged_retirement.clone();
        snapshot
            .session_history_errors
            .extend(guard.session_history_errors.clone());
        *guard = snapshot;
    }
}

/// Health members left out when they have nothing to report. `ck health` prints
/// a null as "unknown", so a healthy module would seem to have unknown errors.
/// The members about the last backup, upload and check stay null, because
/// readers take that as "none so far".
const LEFT_OUT_WHEN_NONE: &[&str] = &[
    "activeRunCode",
    "activeRunKind",
    "captureFailureGateAgeMs",
    "catalogWriteError",
    "configError",
    "journalWarningReason",
    "keystoreError",
    "lastPublishFailure",
    "lastStagedRetirement",
    "readinessRefused",
    "storeRefreshError",
    "sweepHalted",
];

pub(crate) struct HealthReport {
    pub(crate) status: HealthStatus,
    pub(crate) detail: String,
    pub(crate) metrics: serde_json::Value,
    pub(crate) summary: Option<String>,
    pub(crate) causes: Vec<Cause>,
    /// When the folder that the sentence of `backupProblem` names as left out was
    /// last saved, in Unix milliseconds.
    pub(crate) last_saved_at: Option<u64>,
}

/// One sentence, also if a stopped restore has most modules still before it.
fn unfinished_restore_sentence(modules: &std::collections::BTreeSet<String>) -> Option<String> {
    let names: Vec<_> = modules
        .iter()
        .map(|module| match module_names::module_name(module) {
            crate::capture::set_aside::RESTORED_SETTINGS => "the CortexKit settings",
            name if name == module => "a module",
            name => name,
        })
        .collect();
    let list = match names.as_slice() {
        [] => return None,
        [name] => {
            return Some(format!(
                "A restore of {name} isn't finished, so its last backup is kept until it is."
            ))
        }
        [first, second] => format!("{first} and {second}"),
        [first, second, rest @ ..] => format!("{first}, {second} and {} more", rest.len()),
    };
    Some(format!(
        "A restore of {list} isn't finished, so their last backups are kept until it is."
    ))
}

impl EngramState {
    pub(crate) fn refresh_hub_cut_delete_count(&self) {
        if let Some(count) = self
            .store
            .as_ref()
            .and_then(|store| store.hub_outstanding_delete_count().ok())
        {
            self.hub_cuts
                .deletes_outstanding
                .store(count, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Health answers from the cached snapshot and in-memory state only: no store,
    /// keystore, or config I/O. Degraded service is reported without asking
    /// the supervisor to restart a responsive module or interrupt an upload.
    #[cfg(test)]
    pub(crate) fn health_report(&self) -> (HealthStatus, String, serde_json::Value) {
        let (status, detail, metrics, _) = self.health_report_with_summary();
        (status, detail, metrics)
    }

    #[cfg(test)]
    pub(crate) fn health_report_with_summary(
        &self,
    ) -> (HealthStatus, String, serde_json::Value, Option<String>) {
        let report = self.current_health_report();
        (report.status, report.detail, report.metrics, report.summary)
    }

    pub(crate) fn current_health_report(&self) -> HealthReport {
        if let Some(report) = self.store_health_report() {
            return report;
        }
        let mut report = self.health_report_at(backup_app::now_ms(), None);
        self.report_lost_commits(&mut report);
        report
    }

    pub(crate) fn stopped_as_a_copy(&self) -> bool {
        self.health_cache
            .read()
            .is_ok_and(|snapshot| snapshot.stopped_as_a_copy())
    }

    #[cfg(test)]
    pub(crate) fn backup_health_problem_at(
        &self,
        account: [u8; 16],
        cloud_configured: bool,
        now_ms: u64,
        pause: Option<engram_store::BackupPause>,
    ) -> Option<serde_json::Value> {
        self.backup_health_problem_with_causes_at(account, cloud_configured, now_ms, pause)
            .0
    }

    /// The display problem and causes use the same snapshot. The overview
    /// can select a different problem, so its caller decides what to send.
    pub(crate) fn backup_health_problem_with_causes_at(
        &self,
        account: [u8; 16],
        cloud_configured: bool,
        now_ms: u64,
        pause: Option<engram_store::BackupPause>,
    ) -> (Option<serde_json::Value>, Vec<Cause>) {
        let mut report = self.health_report_at(
            now_ms,
            Some(OverviewHealth {
                account,
                cloud_configured,
                pause,
            }),
        );
        let mut problem = report
            .metrics
            .as_object_mut()
            .and_then(|m| m.remove("backupProblem"));
        if let (Some(problem), Some(at)) = (&mut problem, report.last_saved_at) {
            problem["lastSavedAt"] = json!(at);
        }
        (problem, report.causes)
    }

    fn health_report_at(&self, now_ms: u64, overview: Option<OverviewHealth>) -> HealthReport {
        let now_unix = now_ms / 1000;
        let mut snap = self
            .health_cache
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        if let Some(overview) = &overview {
            snap.backup_pause = overview.pause;
        }
        snap.backup_pause = snap
            .backup_pause
            .filter(|pause| pause.until_at_ms.is_none_or(|until| until > now_ms));
        let pause_health = snap
            .backup_pause
            .map(|pause| backup_app::pause::health(pause, now_ms));
        let pause_overdue = pause_health.as_ref().is_some_and(|(ok, _)| !ok);
        let credit_notice = overview
            .as_ref()
            .map(|overview| overview.account)
            .or(snap.account_id)
            .and_then(|account| self.backup_usage_cache.credit.latest(account))
            .and_then(backup_app::credit::Reading::notice);
        let key_failure = if snap.keystore_error.is_none() {
            self.keystore
                .as_ref()
                .and_then(keystore::KeystoreFile::key_failure)
        } else {
            None
        };
        // Only an existing readable enrollment can record a key failure.
        // A ceremony may have found it after the last health refresh.
        snap.enrolled |= key_failure.is_some();
        let key_error = key_failure.as_ref().map(keystore::KeyFailure::report);
        if let (Some(journal), Some(error)) = (&mut snap.last_journal, &key_error) {
            journal.sizes = None;
            journal.error = Some(error.clone());
        }
        let removed = snap
            .device
            .is_some_and(|device| self.membership.is_removed(device));
        let owed_change = snap
            .key_change_owed
            .filter(|change| !removed && change.is_news(now_ms));
        let key_change_owed = owed_change.map(|change| change.report());
        use crate::enrollment::account_removal::{AMBIGUOUS, AMBIGUOUS_SENTENCE};
        let account_removal_ambiguous = !removed
            && snap
                .account_id
                .zip(snap.device)
                .is_some_and(|(account, device)| self.account_removal.ambiguous(account, device));
        let mut session_non_recovery_problem = false;
        let mut raw_session_problems = Vec::new();
        if snap.local_sessions_only {
            snap.session_backup = SessionBackupStatus::default();
            snap.session_phases.clear();
            snap.session_upload_fault = None;
            snap.session_history_errors.clear();
        } else {
            let progress = self.session_progress_health.lock().ok();
            let empty_progress = crate::state::SessionProgressHealth::default();
            let progress = progress.as_deref().unwrap_or(&empty_progress);
            let now = tokio::time::Instant::now();
            let retry_expired = |id: &[u8; 16]| {
                progress.recovery_retries.get(id).is_some_and(|&started| {
                    now.duration_since(started) >= RECOVERY_RETRY_HEALTH_WINDOW
                })
            };
            snap.session_phases = snap.session_backup.phases(progress, retry_expired);
            snap.session_history_errors.retain(|id, _| {
                !snap.session_backup.held_elsewhere.contains(id)
                    && !progress.held_elsewhere.contains(id)
                    && !snap.session_backup.not_backed_up.contains_key(id)
            });
            let is_held_elsewhere = |id: &[u8; 16]| {
                snap.session_backup.held_elsewhere.contains(id)
                    || progress.held_elsewhere.contains(id)
            };
            let actionable_overdue = |(id, blocker): (&[u8; 16], &SessionBackupBlocker)| {
                matches!(blocker, SessionBackupBlocker::RenewalOverdue)
                    && !is_held_elsewhere(id)
                    && !progress.recovery_retries.contains_key(id)
                    && !progress.waiting_for_room.contains_key(id)
            };
            // A lease wait or verification takes display precedence over an error
            // for the same session. Check the raw progress as well so a hidden
            // error cannot be mistaken for normal recovery.
            let counts = |id: &[u8; 16]| {
                !is_held_elsewhere(id)
                    && !snap.session_backup.is_parked(id)
                    && !snap.session_backup.not_backed_up.contains_key(id)
            };
            let upload_failed = progress.upload_errors.keys().any(counts);
            snap.session_upload_fault = progress
                .upload_errors
                .iter()
                .filter(|(id, _)| counts(id))
                .find_map(|(_, fault)| *fault);
            let renewal_failed = progress.renewal_errors.iter().any(counts)
                || progress.recovery_retries.keys().any(|id| {
                    counts(id) && retry_expired(id) && !progress.waiting_for_worker.contains(id)
                });
            let renewal_overdue = snap.session_backup.blocked.iter().any(actionable_overdue);
            session_non_recovery_problem = upload_failed || renewal_failed || renewal_overdue;
            if upload_failed {
                raw_session_problems.push(session_upload_sentence(&snap).into());
            }
            if renewal_failed {
                raw_session_problems.push(SESSION_RENEWAL_HEALTH_SUMMARY.into());
            }
            if renewal_overdue {
                raw_session_problems.push(SESSION_RENEWAL_OVERDUE_HEALTH_SUMMARY.into());
            }
        }
        let session_backup_blocked = snap.session_backup.lease_read_failed
            || snap.session_phases.keys().any(|phase| {
                !matches!(
                    phase,
                    SessionBackupPhase::Uploading
                        | SessionBackupPhase::RetryingRecovery
                        | SessionBackupPhase::WaitingForRoom
                )
            });
        let capture_failure_gate = self.capture_failure_gate_evaluation();
        // A refreshed snapshot below the failure ceiling proves the gate open:
        // the gate can only hold at the ceiling. That proof wins over the
        // scheduler's cached verdict, which is only re-evaluated when a capture
        // is due. A manual `backup.run` that succeeds resets the streak, and
        // without this the cached "halted" verdict would stay on health until
        // the next due capture, about a day later. A real failure streak at the
        // ceiling keeps the cached verdict, or unknown before the first one.
        let streak_below_ceiling = snap.computed_at.is_some()
            && !failure_streak_can_close_capture_gate(
                snap.capture_outcome_code.as_deref(),
                snap.capture_failure_count,
            );
        let capture_failure_halted = if streak_below_ceiling {
            Some(false)
        } else {
            capture_failure_gate.halted()
        };
        let active_run = self.active_run.load(std::sync::atomic::Ordering::Acquire);
        let captures_running = (active_run == RunKind::Backup.metric_code()) as u8;
        let oldest_op = self.in_flight_ops.lock().ok().and_then(|ops| {
            ops.values()
                .max_by_key(|(_, started)| started.elapsed())
                .map(|(method, started)| (method.clone(), started.elapsed().as_millis() as u64))
        });
        let publish_state = engram_core::scheduler::publish_staleness(
            now_unix * 1000,
            snap.last_publish_unix.map(|unix| unix * 1000),
        );
        let publish_age_secs = snap
            .last_publish_unix
            .map(|unix| now_unix.saturating_sub(unix));
        // Never published is informational during a fresh enrollment. A stale
        // publication is degraded even while an upload is working to catch up.
        let wipe_ready_at_ms = snap
            .account_id
            .and_then(|account| self.backup_usage_cache.wipe_ready_at_ms(account, now_ms));
        // A wipe started here waits for the person, also if no backup was staged
        // that could say so.
        let wipe_pending = wipe_ready_at_ms.is_none()
            && snap.capture_outcome_code.as_deref()
                == Some(engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE);
        let publish_loud = snap.backup_pause.is_none()
            && credit_notice.is_none()
            && wipe_ready_at_ms.is_none()
            && matches!(
                publish_state,
                engram_core::scheduler::PublishStaleness::Behind
                    | engram_core::scheduler::PublishStaleness::StaleLoud
            );
        let verify_cause = scheduled_verify_cause(snap.last_verify_run.as_ref());
        let keystore_unreadable = snap.keystore_error.is_some();
        let journal_large =
            journal_size_warning(snap.last_journal.as_ref().and_then(|last| last.sizes));
        let readiness_refusal = self
            .readiness_refusal
            .read()
            .map(|refusal| refusal.clone())
            .unwrap_or_default();
        let cloud_configured = self.cloud_configured(&serde_json::Value::Null);
        let config_error = self.settings.error();
        // Say that uploads wait for another network only when that is what
        // they wait for: not while one runs, and not when a pause or missing
        // credit would hold them anyway.
        let metered_hold = snap.enrolled
            && cloud_configured
            && (snap.staged_unpublished > 0 || snap.session_backup.uploads_waiting)
            && snap.backup_pause.is_none()
            && credit_notice.is_none()
            && active_run != RunKind::Backup.metric_code()
            && active_run != RunKind::Publish.metric_code()
            && self.metered_network_holds_uploads();
        let restore_waits_for_network = snap.enrolled
            && cloud_configured
            && snap.backup_pause.is_none()
            && credit_notice.is_none()
            && self.metered_network_holds_uploads()
            && crate::restore_runtime::confirmed::reuse::awaiting_first_full(self);
        let sweep_health = cloud::cached_sweep_health(snap.account_id);
        let sweep_halted = sweep_health.halted;
        let recovery_pending = self.restore_recovery_refusal();
        let ambiguities = self.restore_recovery_ambiguity_detail();
        let retired_cache_warnings = self
            .retired_cache_warnings
            .get()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let archive_cleanup_pending = crate::hub_cut_jobs::archive::cleanup_pending(self);
        // A single old error is not evidence that reads continued to fail
        // while a long backup kept the scheduler from refreshing health.
        let store_unreadable = snap.store_refresh_failure.as_ref().is_some_and(|failure| {
            failure
                .last_failed_at
                .saturating_duration_since(failure.first_failed_at)
                >= STORE_REFRESH_FAILURE_LIMIT
        });
        let degrading_publish_failure = snap.last_publish_failure.as_ref().filter(|failure| {
            failure.code != engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE
                && failure.code != engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE
        });
        // Filling the staging queue is expected while cloud uploads cannot run.
        let capture_backpressured = snap.capture_halted && credit_notice.is_none();
        let disk_space_held = waits_for_disk_space(&snap);
        let half_placed = self.confirmed_restore.half_placed();
        let restore_unavailable = self.confirmed_restore.restore_unavailable_for_an_hour();
        let composite = [
            (!half_placed.is_empty(), "restore_unfinished"),
            (restore_unavailable, "restore_unavailable"),
            (sweep_halted.is_some(), "backup_cleanup_halted"),
            (journal_large, "backup_journal_large"),
            (
                !snap.descriptor_rejections.is_empty(),
                "backup_list_rejected",
            ),
            (
                absent_sources_degrade_health(&snap.absent_sources),
                "backup_source_missing",
            ),
            (
                !snap.refused_exclusions.is_empty(),
                "backup_exclusion_refused",
            ),
            (
                !snap.over_limit.skips.is_empty(),
                "backup_project_over_limit",
            ),
            (!snap.repo_root_skips.is_empty(), "backup_project_skipped"),
            (snap.left_out.degrades_health(), "backup_files_left_out"),
            (readiness_refusal.is_some(), "backup_not_ready"),
            (
                !retired_cache_warnings.is_empty(),
                "backup_retired_cache_kept",
            ),
            (archive_cleanup_pending, "archive_cleanup_pending"),
            (
                self.catalog_write_error.is_some(),
                "backup_list_write_failed",
            ),
        ];
        let composite_holds = composite.iter().any(|(holds, _)| *holds);
        // The backups themselves work, so this is no backup problem on the page of
        // the backups. That page adds the warning to its own text.
        let wrong_recovery_lock = snap.recovery_health
            == Some(crate::enrollment::recovery_renewal::RecoveryHealth::WrongLock);
        let otherwise_healthy = recovery_pending.is_none()
            && ambiguities.is_empty()
            && !composite_holds
            && !capture_backpressured
            && capture_failure_halted == Some(false)
            && !publish_loud
            && !pause_overdue
            // A draining backup wipe is an operator's clean start, not a
            // failure: captures stage and publish once the cloud reopens.
            && degrading_publish_failure.is_none()
            && verify_cause.is_none()
            && !keystore_unreadable
            && !snap.keys_out_of_date
            && !removed
            && !snap.account_gone
            && snap.account_changed.is_none()
            && key_change_owed.is_none()
            && !account_removal_ambiguous
            && !wrong_recovery_lock
            && key_failure.is_none()
            && snap.session_history_errors.is_empty()
            && !disk_space_held
            && config_error.is_none()
            && !store_unreadable;
        let recovering = snap.session_phases.keys().any(|phase| {
            matches!(
                phase,
                SessionBackupPhase::WaitingForPreviousLease
                    | SessionBackupPhase::VerifyingHistory
                    | SessionBackupPhase::FinishingRecovery
            )
        });
        let recovery_phases_only = snap.session_phases.keys().all(|phase| {
            matches!(
                phase,
                SessionBackupPhase::WaitingForPreviousLease
                    | SessionBackupPhase::VerifyingHistory
                    | SessionBackupPhase::Uploading
                    | SessionBackupPhase::RetryingRecovery
                    | SessionBackupPhase::FinishingRecovery
                    | SessionBackupPhase::WaitingForRoom
            )
        });
        let starting_up = otherwise_healthy
            && self.process_started_at.elapsed() < STARTING_UP_HEALTH_WINDOW
            && recovering
            && recovery_phases_only
            && !session_non_recovery_problem
            && !snap.session_backup.lease_read_failed;
        let status = if otherwise_healthy && (!session_backup_blocked || starting_up) {
            HealthStatus::Ok
        } else {
            HealthStatus::Degraded
        };
        let publish_reason = match &snap.last_publish_failure {
            _ if wipe_ready_at_ms.is_some() => {
                Some(wipe_draining_sentence(wipe_ready_at_ms, now_ms))
            }
            Some(failure) => Some(
                pause_health
                    .as_ref()
                    .and_then(|_| paused_failure_sentence(&failure.code))
                    .map_or_else(|| publish_failure_sentence(failure, now_unix), Into::into),
            ),
            None => wipe_pending.then(|| WIPE_PENDING_SENTENCE.into()),
        };
        let health_text = health_text_with_publish_reason(
            &HealthDetailSnapshot {
                backup: &snap,
                now_unix,
                readiness_refused: readiness_refusal.is_some(),
                catalog_write_failed: self.catalog_write_error.is_some(),
                capture_failure_halted,
            },
            publish_reason.as_deref(),
            pause_health.as_ref().map(|(_, sentence)| sentence.as_str()),
            metered_hold,
            restore_waits_for_network,
        );
        // A sentence that contains the whole text names the folder, too.
        let folder_text = health_text
            .names_one_over_limit
            .then(|| health_text.detail.clone());
        let mut detail = health_text.detail;
        let (session_problems, session_recovery) = session_summary_reasons(&snap);
        let mut summary_reasons = raw_session_problems;
        summary_reasons.extend(session_problems);
        summary_reasons.extend(health_text.summary_reasons);
        if let Some(sentence) = unfinished_restore_sentence(&half_placed) {
            detail = format!("{sentence} {detail}");
            summary_reasons.push(sentence);
        }
        if restore_unavailable {
            let sentence = crate::restore_runtime::confirmed::RESTORE_UNAVAILABLE;
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.into());
        }
        if self.confirmed_restore.active() {
            let sentence = crate::restore_runtime::confirmed::BACKUP_PAUSED;
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.into());
        }
        if let Some(notice) = snap
            .upload_lapses
            .notice()
            .filter(|_| !snap.account_gone && snap.account_changed.is_none())
        {
            detail = format!("{detail} {notice}");
            summary_reasons.push(notice);
        }
        if summary_reasons.is_empty() {
            summary_reasons.extend(session_recovery);
        }
        if let Some(credit_notice) = credit_notice {
            detail = if status == HealthStatus::Ok {
                credit_notice
            } else {
                summary_reasons.insert(0, credit_notice.clone());
                format!("{credit_notice} {detail}")
            };
        }
        if let Some((sentence, _)) = &key_change_owed {
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.clone());
        }
        if account_removal_ambiguous {
            detail = format!("{AMBIGUOUS_SENTENCE} {detail}");
            summary_reasons.insert(0, AMBIGUOUS_SENTENCE.into());
        }
        if wrong_recovery_lock {
            let sentence = crate::enrollment::recovery_renewal::WRONG_LOCK_SENTENCE;
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.into());
        }
        let missing_keys = self.key_refresh.sentence();
        if snap.keys_out_of_date {
            detail = format!("{missing_keys} {detail}");
            summary_reasons.insert(0, missing_keys.clone());
        }
        if removed
            && !summary_reasons
                .iter()
                .any(|reason| reason.starts_with(REMOVED_COMPUTER_SENTENCE.trim_end_matches('.')))
        {
            detail = format!("{REMOVED_COMPUTER_SENTENCE} {detail}");
            summary_reasons.insert(0, REMOVED_COMPUTER_SENTENCE.into());
        }
        let keys_lost = self
            .keystore
            .as_ref()
            .is_some_and(keystore::KeystoreFile::keys_lost)
            .then_some(snap.only_computer);
        if let Some(failure) = &key_failure {
            let sentence = failure.sentence(keys_lost);
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.into());
        }
        if snap.account_gone
            && !summary_reasons
                .iter()
                .any(|reason| reason.starts_with(ACCOUNT_GONE_SENTENCE.trim_end_matches('.')))
        {
            detail = format!("{ACCOUNT_GONE_SENTENCE} {detail}");
            summary_reasons.insert(0, ACCOUNT_GONE_SENTENCE.into());
        }
        if let Some(problem) = snap.account_changed {
            let (_, sentence) = problem.words();
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.into());
        }
        if let Some(reason) = &config_error {
            detail = format!("Settings are invalid: {reason}. {detail}");
            summary_reasons.insert(0, "The backup settings are invalid.".into());
        }
        if !retired_cache_warnings.is_empty() {
            detail = format!("{} {detail}", retired_cache_warnings.join(" "));
            summary_reasons.insert(
                0,
                "An old backup cache must be moved aside before restarting Backup and Restore."
                    .into(),
            );
        }
        if archive_cleanup_pending {
            let sentence = crate::hub_cut_jobs::archive::CLEANUP_SENTENCE;
            detail = format!("{sentence} {detail}");
            summary_reasons.insert(0, sentence.into());
        }
        if store_unreadable {
            detail = format!(
                "The backup store could not be read for at least 10 minutes. Backup status may be out of date. {detail}"
            );
            summary_reasons.insert(
                0,
                "The backup store has been unreadable for at least 10 minutes.".into(),
            );
        }
        if let Some((_, reason)) = &recovery_pending {
            detail = format!("{reason}. {detail}");
            summary_reasons.insert(
                0,
                "Restore recovery must finish before backups can run.".into(),
            );
        }
        if !ambiguities.is_empty() {
            detail = format!("{ambiguities} {detail}");
            summary_reasons.insert(
                0,
                "A restore needs inspection before backups can run.".into(),
            );
        }
        if sweep_health.orphan_set_warning {
            detail = format!(
                "The cloud's daily cleanup check is getting large; tell the engram maintainers. {detail}"
            );
            summary_reasons.insert(
                0,
                "The cloud's daily cleanup check is getting large; tell the Backup and Restore maintainers."
                    .into(),
            );
        }
        if let Some(halt) = &sweep_halted {
            detail = format!(
                "Cloud cleanup stopped: {}; it needs an operator. {detail}",
                halt.reason
            );
            summary_reasons.insert(0, "Cloud cleanup stopped and needs an operator.".into());
        }
        let check_cloud_configured = overview
            .as_ref()
            .map_or(cloud_configured, |overview| overview.cloud_configured);
        let mut problems = BackupProblems::default();
        problems.classified(
            config_error
                .is_some()
                .then_some(("cloud_config_invalid", detail.as_str())),
        );
        problems.classified(
            ((snap.enrolled || overview.is_some())
                && !check_cloud_configured
                && snap.account_changed.is_none())
            .then_some((
                crate::backup_app::NO_CLOUD_CODE,
                crate::backup_app::NO_CLOUD_SENTENCE,
            )),
        );
        if overview.is_some_and(|overview| snap.account_id != Some(overview.account)) {
            // Only the explicit pause is known to belong to the new account.
            problems.classified(
                pause_health
                    .as_ref()
                    .filter(|(ok, _)| !ok)
                    .map(|(_, sentence)| ("paused", sentence.as_str())),
            );
        } else {
            let detail = detail.as_str();
            problems.classified(
                recovery_pending
                    .as_ref()
                    .map(|(code, _)| (code.as_str(), detail)),
            );
            // Every backup that would read the restored folder is refused.
            problems.classified(
                (!ambiguities.is_empty()).then_some(("restore_recovery_pending", detail)),
            );
            problems.classified(keystore_unreadable.then_some(("keystore_unreadable", detail)));
            problems.classified(
                snap.account_changed
                    .map(crate::enrollment::account_change::Problem::words),
            );
            problems.classified(
                snap.account_gone
                    .then_some((ACCOUNT_GONE_CODE, ACCOUNT_GONE_SENTENCE)),
            );
            problems.classified(
                key_failure
                    .as_ref()
                    .map(|failure| (failure.code(), failure.sentence(keys_lost))),
            );
            problems.classified(
                removed.then_some(("publish_device_not_enrolled", REMOVED_COMPUTER_SENTENCE)),
            );
            problems.classified(
                snap.keys_out_of_date
                    .then_some(("keys_out_of_date", missing_keys.as_str())),
            );
            problems.classified(wipe_pending.then_some((
                engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE,
                WIPE_PENDING_SENTENCE,
            )));
            if let Some(failure) = degrading_publish_failure {
                problems.consider(
                    (&failure.code, publish_reason.as_deref().unwrap_or(detail)),
                    || [attempt_cause(&failure.code)],
                );
            }
            // Not only once the schedule has given up: no later backup from here
            // can work, either.
            problems.classified(
                snap.copied_computer()
                    .then_some((COPIED_COMPUTER_CODE, COPIED_COMPUTER_SENTENCE)),
            );
            let failure_gate_closed = capture_failure_halted == Some(true);
            let metered_capture = metered_hold && capture_backpressured && !failure_gate_closed;
            if capture_backpressured || failure_gate_closed {
                let outcome = snap.capture_outcome_code.as_deref();
                let observations = Observations {
                    waiting: Some(snap.staged_unpublished),
                    capture_failure_count: Some(snap.capture_failure_count),
                    streak_started_at: snap.capture_failure_streak_started_at,
                    ..Observations::default()
                };
                problems.consider(
                    (
                        outcome.unwrap_or("capture_halted"),
                        if metered_capture {
                            backup_app::METERED_SENTENCE
                        } else {
                            detail
                        },
                    ),
                    || {
                        [
                            capture_backpressured
                                .then(|| {
                                    specific_cause("capture_waiting_for_uploads", observations)
                                })
                                .flatten(),
                            metered_capture
                                .then(|| specific_cause("network_metered", Observations::default()))
                                .flatten(),
                            failure_gate_closed
                                .then(|| specific_cause("capture_repeated_failures", observations))
                                .flatten(),
                            outcome.and_then(attempt_cause),
                        ]
                    },
                );
            }
            if let Some((false, sentence)) = &pause_health {
                problems.classified(Some(("paused", sentence.as_str())));
            }
            problems.classified(disk_space_held.then_some((
                engram_store::NOT_ENOUGH_DISK_SPACE_CODE,
                snap.disk_space_refusal.as_deref().unwrap_or(detail),
            )));
            if publish_loud {
                problems.consider(
                    (
                        "publish_stale",
                        if metered_hold {
                            backup_app::METERED_SENTENCE
                        } else {
                            detail
                        },
                    ),
                    || {
                        [specific_cause(
                            "publish_stale",
                            Observations {
                                last_publish_unix: snap.last_publish_unix,
                                ..Observations::default()
                            },
                        )]
                    },
                );
            }
            if metered_hold && !metered_capture {
                problems.metered_uploads_waiting();
            }
            if let Some(code) = verify_cause {
                problems.consider(("verify_failed", detail), || {
                    [specific_cause(code, Observations::default())]
                });
            }
            problems.classified(store_unreadable.then_some(("store_failed", detail)));
            if account_removal_ambiguous {
                problems.consider((AMBIGUOUS, AMBIGUOUS_SENTENCE), || {
                    [specific_cause(AMBIGUOUS, Observations::default())]
                });
            }
            if let (Some(change), Some((sentence, name))) = (owed_change, &key_change_owed) {
                problems.consider(
                    (crate::enrollment::key_change::CODE, sentence.as_str()),
                    || {
                        [specific_cause(
                            if change.needs_person {
                                "key_change_needs_person"
                            } else {
                                "key_change_owed"
                            },
                            Observations {
                                computer_name: name.as_deref(),
                                ..Observations::default()
                            },
                        )]
                    },
                );
            }
            if composite_holds {
                problems.consider(("backup_health_degraded", detail), || {
                    composite
                        .into_iter()
                        .filter(|(holds, _)| *holds)
                        .map(|(_, code)| specific_cause(code, Observations::default()))
                });
            }
        }
        let last_saved_at = snap
            .over_limit
            .last_saved_at
            // Nothing can be restored once the backups are being deleted.
            .filter(|_| wipe_ready_at_ms.is_none())
            .filter(|_| {
                problems
                    .selected
                    .zip(folder_text.as_deref())
                    .is_some_and(|((_, sentence), text)| sentence.contains(text))
            });
        let backup_problem = problems
            .selected
            .map(|(code, sentence)| json!({"code": code, "sentence": sentence}));
        let causes = problems.causes;
        let capture_halted = if snap.capture_halted {
            Some(true)
        } else {
            capture_failure_halted
        };
        let capture_idle =
            snap.capture_outcome_code.as_deref() == Some(engram_store::NOTHING_TO_CAPTURE_CODE);
        let mut metrics = json!({
            "sweepHalted": sweep_halted,
            "lastJournal": last_journal_json(snap.last_journal.as_ref()),
            "journalWarningReason": if journal_large { Some("journal_plaintext_above_half_cap") } else { None },
            // Enrollment is unknown, not false, when the keystore is unreadable.
            "enrolled": if keystore_unreadable { serde_json::Value::Null } else { json!(snap.enrolled) },
            "staged": snap.staged,
            "lastPublished": snap.last_published,
            "cloudConfigured": cloud_configured,
            "configError": config_error,
            "captureBackpressureLimit": BACKPRESSURE_CAPTURE_LIMIT,
            "captureFailureCeiling": CAPTURE_FAILURE_CEILING,
            "keystoreError": snap.keystore_error.or(key_error),
            "catalogWriteError": self.catalog_write_error,
            "descriptorRejections": snap.descriptor_rejections.iter().map(|(module_id, reason)| json!({"module": module_id, "reason": reason})).collect::<Vec<_>>(),
            "absentPortableSources": snap.absent_sources.iter().map(|source| json!({"entryId": source.entry_id, "reason": source.reason, "everCaptured": source.ever_captured})).collect::<Vec<_>>(),
            "refusedTableExclusions": snap.refused_exclusions.iter().map(|(entry_id, reason)| json!({"entryId": entry_id, "reason": reason})).collect::<Vec<_>>(),
            "repoBackupSkips": snap.over_limit.skips.iter().chain(snap.repo_root_skips.iter()).map(repo_budget::skip_json).collect::<Vec<_>>(),
            "plainFileSkips": snap.plain_file_skips.iter().map(|(entry_id, reason)| json!({
                "entryId": entry_id,
                "reason": reason,
            })).collect::<Vec<_>>(),
            "sessionHistoryErrors": snap.session_history_errors.iter().map(|(session, message)| json!({"sessionRef":hex16(session),"code":session_writer_stop_code(message),"message":message})).collect::<Vec<_>>(),
            "sessionBackupBlocked": session_backup_blocked,
            "capturesRunning": captures_running,
            "stagedUnpublished": snap.staged_unpublished,
            "captureHalted": capture_halted,
            "captureBackpressureHalted": snap.capture_halted,
            "captureFailureCeilingReached": capture_failure_halted,
            "captureFailureGateState": capture_failure_gate.state_name(),
            "captureFailureGateAgeMs": capture_failure_gate
                .age()
                .map(|age| age.as_millis() as u64),
            "captureConsecutiveFailures": snap.capture_failure_count,
            "captureIdle": capture_idle,
            // Null ages mean no completed cloud backup, not a very old backup.
            "lastPublishUnix": snap.last_publish_unix,
            "publishAgeSeconds": publish_age_secs,
            "publishing": publish_metrics_json(&snap.publish, now_unix),
            "lastPublishFailure": snap.last_publish_failure,
            "lastStagedRetirement": snap.last_staged_retirement,
            "publishStaleness": match publish_state {
                engram_core::scheduler::PublishStaleness::NeverPublished => "never_published",
                engram_core::scheduler::PublishStaleness::Fresh => "fresh",
                engram_core::scheduler::PublishStaleness::Behind => "behind",
                engram_core::scheduler::PublishStaleness::StaleLoud => "stale",
            },
            // Publish progress and activeRunKind show what continued while
            // a long run froze the cached counters.
            "snapshotAgeMs": snap
                .computed_at
                .map(|at| at.elapsed().as_millis() as u64)
                .unwrap_or(0),
            "activeRunKind": match active_run {
                0 => serde_json::Value::Null,
                code => json!(RunKind::name_for_metric_code(code)),
            },
            "activeRunCode": (active_run != 0).then_some(active_run),
            "unrecoveredRestoreRuns": self.unrecovered_restore_runs.load(std::sync::atomic::Ordering::Relaxed),
            "lastVerify": last_verify_json(
                snap.last_verify.as_ref(),
                snap.last_verify_run.as_ref(),
            ),
        });
        if let Some(problem) = backup_problem {
            metrics["backupProblem"] = problem;
        }
        if !snap.session_backup.not_backed_up.is_empty() {
            metrics["sessionBackupNotContinued"] = json!(snap.session_backup.not_backed_up.iter()
                .map(|(id, older)| json!({"sessionRef": hex16(id), "cloudBackup": false, "olderCopyInBackup": older}))
                .collect::<Vec<_>>());
        }
        metrics["sessionDoor"] = json!({
            "openOffsetsWatches": self.offsets_watches.open_by_caller(),
            "calls": self.session_door_metrics.snapshot(),
        });
        if let Some((method, age_ms)) = oldest_op {
            metrics["oldestOpMethod"] = json!(method);
            metrics["oldestOpAgeMs"] = json!(age_ms);
        }
        let deletes = self
            .hub_cuts
            .deletes_outstanding
            .load(std::sync::atomic::Ordering::Relaxed);
        if deletes != 0 {
            metrics["hubCutDeletesOutstanding"] = json!(deletes);
        }
        let handoff_defects = self.hub_cuts.handoff_defects();
        if !handoff_defects.is_empty() {
            metrics["hubCutHandoffErrors"] = json!(handoff_defects);
        }
        metrics["readinessRefused"] = json!(readiness_refusal);
        metrics["retiredCacheWarnings"] = json!(retired_cache_warnings);
        metrics["storeRefreshError"] =
            json!(snap.store_refresh_failure.as_ref().map(|f| &f.detail));
        metrics["restoreRecoveryFailures"] = self.restore_recovery_failures_json();
        metrics["restoreCleanupPending"] = self.restore_cleanup_pending_json();
        snap.left_out.add_metrics(&mut metrics);
        if let Some(members) = metrics.as_object_mut() {
            members.retain(|name, value| {
                !(value.is_null() && LEFT_OUT_WHEN_NONE.contains(&name.as_str()))
            });
        }
        let summary = if starting_up {
            STARTING_UP_HEALTH_SUMMARY.to_owned()
        } else if status == HealthStatus::Ok {
            health_summary_sentence(&detail)
        } else {
            render_health_summary(summary_reasons)
        };
        HealthReport {
            status,
            detail,
            metrics,
            summary: Some(summary),
            causes,
            last_saved_at,
        }
    }

    /// Fold one durable publish transition into the health snapshot. The publish
    /// loop calls this after its store write, so the probe stays free of I/O and
    /// reported progress never runs ahead of the persisted rows.
    pub(crate) fn record_publish_progress(&self, event: cloud::PublishProgress) {
        use cloud::PublishProgress as P;
        let mut clear_failure = false;
        {
            let Ok(mut snap) = self.health_cache.write() else {
                return;
            };
            let progressed = match event {
                // A fresh reservation (initial, replayed, or rotated) restarts
                // the batch counters; the loop re-emits every already-durable
                // batch as it walks, so the prefix counts rebuild immediately.
                P::Reserved {
                    generation,
                    expires_at_ms,
                    total_batches,
                } => {
                    snap.publish = PublishHealth {
                        in_flight: true,
                        generation: Some(generation),
                        claimed_batches: 0,
                        uploaded_batches: 0,
                        total_batches: Some(total_batches),
                        reservation_expires_at_ms: Some(expires_at_ms),
                    };
                    Some(generation)
                }
                // Events from a superseded publication (an older generation
                // resumed late) must not scribble over the current one.
                P::Extended {
                    generation,
                    expires_at_ms,
                } if snap.publish.generation == Some(generation) => {
                    snap.publish.reservation_expires_at_ms = Some(expires_at_ms);
                    None
                }
                P::Claimed {
                    generation,
                    claimed,
                } if snap.publish.generation == Some(generation) => {
                    snap.publish.claimed_batches = claimed;
                    Some(generation)
                }
                P::Uploaded {
                    generation,
                    uploaded,
                } if snap.publish.generation == Some(generation) => {
                    snap.publish.uploaded_batches = uploaded;
                    Some(generation)
                }
                _ => None,
            };
            if let Some(generation) = progressed {
                // Progress on another backup says nothing about unreadable
                // staging. Keep that failure until it is retried or replaced.
                clear_failure = !snap.last_publish_failure.as_ref().is_some_and(|failure| {
                    failure.generation_seq != generation && failure.is_unreadable_staging()
                });
                if clear_failure {
                    snap.last_publish_failure = None;
                }
            }
        }
        if clear_failure {
            self.persist_last_publish_failure(None);
        }
    }

    pub(crate) fn persist_last_publish_failure(&self, failure: Option<&PublishFailure>) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let result = match failure {
            Some(failure) => store.put_last_publish_failure(&engram_store::LastPublishFailureRow {
                generation_seq: failure.generation_seq,
                code: failure.code.clone(),
                at: failure.at,
                used_bytes: failure.used_bytes,
                quota_bytes: failure.quota_bytes,
            }),
            None => store.clear_last_publish_failure(),
        };
        if let Err(error) = result {
            tracing::warn!(error = %error, "could not save the last upload failure");
        }
    }

    pub(crate) fn update_last_publish_failure(&self, failure: Option<PublishFailure>) {
        if let Ok(mut snap) = self.health_cache.write() {
            snap.last_publish_failure = failure.clone();
        }
        self.persist_last_publish_failure(failure.as_ref());
    }

    pub(crate) fn load_last_publish_failure(&self) -> Option<PublishFailure> {
        let store = self.store.as_ref()?;
        let failure = match store.last_publish_failure() {
            Ok(Some(failure)) => failure,
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(error = %error, "could not read the last upload failure");
                return None;
            }
        };
        match store.unpublished_generation(Some(failure.generation_seq)) {
            // Another computer can use this one's entry whether the refused backup
            // still waits here or not.
            Ok(waiting) if waiting.is_some() || failure.code == COPIED_UPLOAD_CODE => {
                Some(PublishFailure {
                    generation_seq: failure.generation_seq,
                    code: failure.code,
                    at: failure.at,
                    used_bytes: failure.used_bytes,
                    quota_bytes: failure.quota_bytes,
                    ready_at_ms: None,
                })
            }
            Ok(_) => {
                if let Err(error) = store.clear_last_publish_failure() {
                    tracing::warn!(error = %error, "could not clear an old upload failure");
                }
                None
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "could not check whether the last upload failure still applies"
                );
                Some(PublishFailure {
                    generation_seq: failure.generation_seq,
                    code: failure.code,
                    at: failure.at,
                    used_bytes: failure.used_bytes,
                    quota_bytes: failure.quota_bytes,
                    ready_at_ms: None,
                })
            }
        }
    }

    /// The cloud names a newest backup under this computer's entry that this
    /// computer knows, or a wipe has left none there. So no other computer has
    /// stopped this one. Nothing less than such an answer may end the state of a
    /// copied computer.
    pub(crate) fn end_copied_state(&self) {
        if let Some(Err(error)) = self.store.as_ref().map(|store| store.end_copied_state()) {
            tracing::warn!(
                error = %error,
                "could not save that no other computer backs up as this one any more"
            );
        }
        if let Ok(mut snap) = self.health_cache.write() {
            snap.last_publish_failure
                .take_if(|failure| failure.is_of_a_copy());
            if snap.copied_computer() {
                snap.capture_outcome_code = None;
                snap.capture_failure_count = 0;
                snap.capture_failure_streak_started_at = None;
            }
        }
    }

    pub(crate) fn record_publish_outcome(
        &self,
        generation_seq: u64,
        result: &Result<Option<serde_json::Value>, (String, String)>,
        quota: Option<(u64, u64)>,
    ) {
        let newer_unreadable = self.health_cache.read().is_ok_and(|snap| {
            snap.last_publish_failure.as_ref().is_some_and(|failure| {
                failure.is_unreadable_staging() && failure.generation_seq > generation_seq
            })
        });
        match result {
            Err((code, _))
                if code == backup_app::credit::PAUSED
                    || code == backup_app::credit::REFUSAL
                    || code == backup_app::STEPPED_ASIDE_CODE => {}
            Err((code, _)) if code == crate::publication::recovery::STAGED_GENERATION_RETIRED => {
                let was_failing = self.health_cache.read().is_ok_and(|snap| {
                    snap.last_publish_failure.as_ref().is_some_and(|failure| {
                        failure.generation_seq == generation_seq && !failure.is_of_a_copy()
                    })
                });
                if was_failing {
                    self.update_last_publish_failure(None);
                }
            }
            Err(error) => {
                // The drain can try an older backup without losing the notice
                // about the newest waiting backup it could not read.
                if newer_unreadable {
                    return;
                }
                let (code, _) = crate::https::name_local_fault(publish_phase_error(error.clone()));
                if engram_store::waits_for_a_wipe(&code) {
                    // A wipe takes the other computer's backup along, and it has
                    // to be finished before anything else can help.
                    self.end_copied_state();
                }
                // An upload that broke off before it could compare the newest
                // backup doesn't show that the other computer stopped.
                if code != COPIED_UPLOAD_CODE
                    && self.health_cache.read().is_ok_and(|snap| {
                        snap.last_publish_failure
                            .as_ref()
                            .is_some_and(PublishFailure::is_of_a_copy)
                    })
                {
                    return;
                }
                let ready_at_ms = (code == engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE)
                    .then(|| cloud::backup_wipe_ready_at_ms(&error.1))
                    .flatten();
                self.update_last_publish_failure(Some(PublishFailure {
                    generation_seq,
                    code,
                    at: unix_now_secs().max(0) as u64,
                    used_bytes: quota.map(|(used, _)| used),
                    quota_bytes: quota.map(|(_, quota)| quota),
                    ready_at_ms,
                }));
            }
            Ok(Some(_)) => {
                self.end_copied_state();
                let unreadable = self.health_cache.read().ok().and_then(|snap| {
                    snap.last_publish_failure
                        .as_ref()
                        .filter(|failure| failure.is_unreadable_staging())
                        .map(|failure| failure.generation_seq)
                });
                let still_waiting = unreadable.is_some_and(|seq| {
                    self.store.as_ref().is_some_and(|store| {
                        store
                            .unpublished_generation(Some(seq))
                            .map_or(true, |row| row.is_some())
                    })
                });
                if !still_waiting {
                    self.update_last_publish_failure(None);
                }
            }
            Ok(None) => {}
        }
    }

    /// Read the durable publication progress: the live reservation and its
    /// claim-batch tallies. Runs on the status op and the snapshot refresh —
    /// both allowed store I/O — never on the health probe path.
    ///
    /// The derivation starts from the RESERVATIONS, not from the newest
    /// staged generation: with several generations staged, the one holding
    /// the live reservation is whichever a publish is (or was last) working
    /// on — a resumed or drained older generation, not necessarily the
    /// newest. Answering idle because the newest staged row has no
    /// reservation while an older one's reservation is live would be a false
    /// all-clear on exactly the restart-safety question this field answers.
    ///
    /// A reservation whose expiry has passed reports as idle: it cannot be
    /// replayed (the publish path rotates or recaptures it), so calling it
    /// IN_FLIGHT would pin the health line on a publish that is not running
    /// and cannot resume. This expiry check, not a timer, is what bounds a
    /// stale IN_FLIGHT after a crash.
    ///
    /// Several live reservations on DIFFERENT generations can coexist only
    /// when an abandoned publish's generation escaped the post-publish
    /// sweep (runs are RunGuard-serialized, and a successful publish sweeps
    /// the other staged rows). The one with claim batches — and among
    /// those the most progressed — is the one uploads ran under, so it is
    /// the honest answer to "what would a restart interrupt".
    pub(crate) fn durable_publish_progress(&self) -> Result<Option<PublishHealth>, String> {
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        let progress = store
            .publication_progress(now_ms)
            .map_err(|error| format!("reading publication progress: {error}"))?;
        let mut best: Option<PublishHealth> = None;
        for row in progress {
            let candidate = PublishHealth {
                in_flight: true,
                generation: Some(row.generation_seq),
                claimed_batches: row.claimed_batches,
                uploaded_batches: row.uploaded_batches,
                total_batches: None,
                reservation_expires_at_ms: Some(row.expires_at),
            };
            let better = match &best {
                None => true,
                Some(current) => {
                    (
                        candidate.claimed_batches,
                        candidate.reservation_expires_at_ms,
                    ) > (current.claimed_batches, current.reservation_expires_at_ms)
                }
            };
            if better {
                best = Some(candidate);
            }
        }
        Ok(best)
    }

    /// Recompute the health snapshot from real state. Runs at startup,
    /// after every run completes, and on every scheduler tick — never on
    /// the health probe path.
    ///
    /// The tick refresh is load-bearing, not belt-and-braces: the other two
    /// sites fire only when a run RETURNS, so a module that has stopped
    /// starting runs stops refreshing entirely. That is precisely the
    /// backpressure state, where the gauge would otherwise freeze at the
    /// moment the stall began and report it forever as current.
    ///
    /// The publish field is re-derived from the durable reservation and
    /// claim-batch rows here, which is also what reports a publish resumed
    /// (or orphaned) across a process restart: the rows survive, so the
    /// derivation does.
    pub(crate) fn refresh_health_cache(&self) {
        self.refresh_health(true);
    }

    /// Prime health with the state file alone. Vault access needs a caller
    /// identity from the daemon, and boot recovery waits until the module
    /// can receive the daemon's reply before asking for keys.
    pub(crate) fn refresh_startup_health_cache(&self) {
        self.refresh_health(false);
    }

    fn record_store_refresh_failure(&self, detail: String) {
        tracing::warn!(detail = %detail, "the health summary could not be refreshed");
        if let Ok(mut snapshot) = self.health_cache.write() {
            let now = tokio::time::Instant::now();
            let first_failed_at = snapshot
                .store_refresh_failure
                .as_ref()
                .map_or(now, |previous| previous.first_failed_at);
            snapshot.store_refresh_failure = Some(StoreRefreshFailure {
                first_failed_at,
                last_failed_at: now,
                detail,
            });
        }
    }

    fn refresh_health(&self, include_keys: bool) {
        let (prior_publish, prior_publish_failure, startup_refresh) = self
            .health_cache
            .read()
            .map(|cache| {
                (
                    cache.publish,
                    cache.last_publish_failure.clone(),
                    cache.computed_at.is_none(),
                )
            })
            .unwrap_or_default();
        let (enrollment, keystore_error) = match self.reporting_enrollment(include_keys) {
            Ok(enrollment) => (enrollment, None),
            Err(detail) => (None, Some(detail)),
        };
        // A store that cannot be read must not become a snapshot that reads
        // as "never published, nothing staged, nothing halted". Every one of
        // those defaults is also a legitimate value on a fresh account, so a
        // fabricated snapshot is indistinguishable from a true one -- and it
        // would stamp computed_at, so the age gauge would call it fresh. On
        // a read failure the previous snapshot stands and its age keeps
        // growing. Record the failure separately from the last known values.
        let mut disk_space_refusal = None;
        let (stats, capture_failure_count, capture_failure_streak_started_at, capture_outcome_code) =
            match self.store.as_ref() {
                None => (engram_store::GenerationStats::default(), 0, None, None),
                Some(store) => {
                    let stats = match store.generation_stats() {
                        Ok(stats) => stats,
                        Err(error) => {
                            self.record_store_refresh_failure(format!(
                                "generation stats unreadable: {error}"
                            ));
                            return;
                        }
                    };
                    let (failures, streak_started_at, outcome_code) = match store.capture_attempt()
                    {
                        Ok(attempt) => attempt
                            .map(|a| {
                                if a.outcome_code.as_deref()
                                    == Some(engram_store::NOT_ENOUGH_DISK_SPACE_CODE)
                                {
                                    disk_space_refusal = a.detail;
                                }
                                (a.consecutive_failures, a.streak_started_at, a.outcome_code)
                            })
                            .unwrap_or((0, None, None)),
                        Err(error) => {
                            self.record_store_refresh_failure(format!(
                                "capture attempt unreadable: {error}"
                            ));
                            return;
                        }
                    };
                    (stats, failures, streak_started_at, outcome_code)
                }
            };
        // Publish progress from the durable rows, so a publish orphaned by
        // a crash or panic is re-derived rather than frozen at its last
        // event (and one that completed or was abandoned reads idle). A read
        // failure keeps the PREVIOUS publish field for the same reason the
        // whole refresh keeps the previous snapshot on failure: a fabricated
        // idle would be indistinguishable from a true one.
        let publish = match self.durable_publish_progress() {
            Ok(Some(mut progress)) => {
                // Only the running loop knows the declaration's batch count;
                // carry it across refreshes while the same generation is
                // still the one in flight.
                if let Ok(previous) = self.health_cache.read() {
                    if previous.publish.in_flight
                        && previous.publish.generation == progress.generation
                    {
                        progress.total_batches = previous.publish.total_batches;
                    }
                }
                progress
            }
            Ok(None) => PublishHealth::default(),
            Err(error) => {
                tracing::warn!(
                    kind = "upload_progress",
                    error = %error,
                    "part of the health summary could not be refreshed; it keeps the older value"
                );
                self.health_cache
                    .read()
                    .map(|previous| previous.publish)
                    .unwrap_or_default()
            }
        };
        // A failed read keeps the previous values for the reason the publish
        // field does: an absent verdict would read as "never checked".
        let (last_verify, last_verify_run) = match self.store.as_ref() {
            None => (None, None),
            Some(store) => match (
                store.last_scheduled_verify(),
                store.last_run_scheduled_verify(),
            ) {
                (Ok(last), Ok(run)) => (last, run),
                (Err(error), _) | (_, Err(error)) => {
                    tracing::warn!(
                        kind = "daily_check",
                        error = %error,
                        "part of the health summary could not be refreshed; it keeps the older \
                        value"
                    );
                    self.health_cache
                        .read()
                        .map(|previous| {
                            (
                                previous.last_verify.clone(),
                                previous.last_verify_run.clone(),
                            )
                        })
                        .unwrap_or_default()
                }
            },
        };
        let prior_journal = self
            .health_cache
            .read()
            .ok()
            .and_then(|cache| cache.last_journal.clone());
        let last_journal = match self.store.as_ref().map(|store| store.generation(None)) {
            Some(Ok(Some(row))) => {
                // Committed generation journals are immutable. Reuse their measured
                // sizes on ticks instead of decrypting a large journal repeatedly.
                if prior_journal
                    .as_ref()
                    .is_some_and(|last| last.pub_id == row.pub_id && last.sizes.is_some())
                {
                    prior_journal
                } else {
                    let read = enrollment
                        .as_ref()
                        .and_then(|enrolled| enrolled.keys.as_ref())
                        .map(|ks| self.resume_generation_journal(&row, ks));
                    let (sizes, error) = match read {
                        Some(Ok((_, sizes))) => (Some(sizes), None),
                        Some(Err(error)) => (None, Some(error)),
                        None => (
                            None,
                            keystore_error.clone().or_else(|| {
                                enrollment.is_none().then(|| "not enrolled".to_string())
                            }),
                        ),
                    };
                    Some(LastJournal {
                        generation: row.device_seq,
                        pub_id: row.pub_id,
                        sizes,
                        error,
                    })
                }
            }
            Some(Err(error)) => {
                tracing::warn!(
                    kind = "record_sizes",
                    error = %error,
                    "part of the health summary could not be refreshed; it keeps the older value"
                );
                prior_journal
            }
            _ => None,
        };
        // A read failure keeps the previous value: an empty list would read as
        // "every descriptor is valid".
        let descriptor_rejections = match self
            .store
            .as_ref()
            .map(engram_store::EngramStore::descriptor_rejection_status)
        {
            None | Some(Ok(None)) => Vec::new(),
            Some(Ok(Some(rejection))) if rejection.active() => rejection
                .modules
                .into_iter()
                .map(|module| (module.module_id, module.reason))
                .collect(),
            Some(Ok(Some(_))) => Vec::new(),
            Some(Err(error)) => {
                tracing::warn!(
                    kind = "rejected_backup_lists",
                    error = %error,
                    "part of the health summary could not be refreshed; it keeps the older value"
                );
                self.health_cache
                    .read()
                    .map(|previous| previous.descriptor_rejections.clone())
                    .unwrap_or_default()
            }
        };
        // Only a full capture looks at every source, so what the last one left
        // out stands until the next. A failed read keeps the previous skips so
        // it doesn't look like the latest backup has no omissions.
        let (
            absent_sources,
            refused_exclusions,
            mut over_limit,
            repo_root_skips,
            plain_file_skips,
            left_out,
        ) = match self
            .store
            .as_ref()
            .map(|store| store.newest_full_generation())
        {
            None | Some(Ok(None)) => Default::default(),
            Some(Ok(Some(row))) => {
                let skips = row.capture_skips.as_deref().unwrap_or_default();
                (
                    absent_portable_sources(skips),
                    refused_table_exclusions(skips),
                    OverLimit::of(&row),
                    skips
                        .iter()
                        .filter(|skip| repo_problem(skip).is_some())
                        .cloned()
                        .collect(),
                    skips_with_cause(
                        skips,
                        engram_store::GenerationCaptureSkipCause::PlainFileOverLimit,
                    ),
                    LeftOut::of(skips),
                )
            }
            Some(Err(error)) => {
                tracing::warn!(
                    kind = "left_out_files",
                    error = %error,
                    "part of the health summary could not be refreshed; it keeps the older value"
                );
                self.health_cache
                    .read()
                    .map(|previous| {
                        (
                            previous.absent_sources.clone(),
                            previous.refused_exclusions.clone(),
                            previous.over_limit.clone(),
                            previous.repo_root_skips.clone(),
                            previous.plain_file_skips.clone(),
                            previous.left_out.clone(),
                        )
                    })
                    .unwrap_or_default()
            }
        };
        over_limit.last_saved_at =
            over_limit
                .skips
                .first()
                .zip(enrollment.as_ref())
                .and_then(|(skip, enrolled)| {
                    self.last_saved_at(
                        &skip.entry_id,
                        enrolled.state.account_id,
                        enrolled.state.device_pseudonym,
                        enrolled.keys.as_ref(),
                    )
                });
        let last_publish_failure = if startup_refresh {
            self.load_last_publish_failure()
        } else {
            prior_publish_failure.clone()
        };
        let local_sessions_only = keystore_error.is_none()
            && enrollment.as_ref().is_none_or(|ks| ks.state.cloud_purged)
            && self.store.as_ref().is_some_and(|store| {
                store
                    .locally_held_containers()
                    .is_ok_and(|sessions| !sessions.is_empty())
            });
        let account_changed = self.backup_account_problem();
        let snapshot = HealthSnapshot {
            account_id: enrollment
                .as_ref()
                .map(|enrolled| enrolled.state.account_id),
            device: enrollment
                .as_ref()
                .map(|enrolled| enrolled.state.device_pseudonym),
            only_computer: enrollment.as_ref().is_some_and(|enrolled| {
                enrolled
                    .state
                    .roster_devices
                    .iter()
                    .all(|(_, device)| *device == enrolled.state.device_pseudonym)
            }),
            backup_pause: enrollment.as_ref().and_then(|enrolled| {
                self.store
                    .as_ref()?
                    .backup_pause(enrolled.state.account_id, backup_app::now_ms())
                    .ok()
                    .flatten()
            }),
            last_journal,
            session_history_errors: self.session_history_errors(),
            session_backup: self.session_backup_status(),
            session_phases: Default::default(),
            session_upload_fault: None,
            local_sessions_only,
            local_only_enrollment: enrollment.as_ref().is_some_and(|enrolled| {
                !enrolled.state.cloud_account && enrolled.state.cloud_quota_bytes.is_none()
            }),
            enrolled: enrollment.is_some(),
            keystore_error,
            missing_recovery_key: enrollment.as_ref().is_some_and(|enrollment| {
                !enrollment.state.cloud_purged
                    && enrollment.state.unknown.missing_recovery_key()
                    && engram_core::wrapper::parse_wrapper_frame(&enrollment.state.wrapper_wire)
                        .is_ok_and(|frame| frame.recovery_key_id.is_none())
            }),
            recovery_health: enrollment.as_ref().and_then(|enrollment| {
                crate::enrollment::recovery_renewal::health(&enrollment.state)
            }),
            recovery_move_health: enrollment
                .as_ref()
                .and_then(|enrollment| crate::enrollment::recovery_move::health(&enrollment.state)),
            keys_out_of_date: enrollment
                .as_ref()
                .and_then(|enrollment| enrollment.keys.as_ref())
                .is_some_and(|ks| !ks.cloud_purged && ks.require_current_bmks().is_err()),
            unfinished_join: enrollment
                .as_ref()
                .filter(|enrolled| !enrolled.state.cloud_purged)
                .and_then(|enrolled| {
                    let listed = &enrolled.state.roster_devices;
                    crate::backup_join::left_on_list(self.store.as_ref()?, listed)
                }),
            account_gone: enrollment.as_ref().is_some_and(|enrollment| {
                enrollment.state.cloud_purged && account_changed.is_none()
            }) && self
                .disconnected_backup_problem(None)
                .is_some_and(|(code, _)| code == ACCOUNT_GONE_CODE),
            account_changed,
            key_change_owed: enrollment
                .as_ref()
                .and_then(|enrollment| self.owed_key_change(&enrollment.state)),
            staged: stats.staged,
            staged_unpublished: stats.staged_unpublished,
            last_published: stats.last_published,
            last_publish_unix: stats.last_publish_unix,
            // Store-backed values are read here, off the health lane. The probe
            // itself remains a cache/atomic-only operation under its five-second
            // bound; the environment-dependent failure verdict lives in its own
            // scheduler-written in-memory cache.
            capture_halted: self.store.as_ref().is_some_and(|store| {
                let keys = enrollment
                    .as_ref()
                    .and_then(|enrollment| enrollment.keys.as_ref());
                // Unreadable counts as held, as it does for the scheduler.
                backlog_holds_captures(self, store, keys, stats.staged_unpublished).unwrap_or(true)
            }),
            capture_failure_count,
            capture_failure_streak_started_at,
            capture_outcome_code,
            disk_space_refusal,
            computed_at: Some(std::time::Instant::now()),
            store_refresh_failure: None,
            publish,
            upload_lapses: enrollment
                .as_ref()
                .map_or_else(Default::default, |enrolled| {
                    enrolled.state.unknown.upload_lapses()
                }),
            last_publish_failure,
            last_staged_retirement: None,
            last_verify,
            last_verify_run,
            descriptor_rejections,
            absent_sources,
            refused_exclusions,
            over_limit,
            repo_root_skips,
            plain_file_skips,
            left_out,
        };
        if snapshot.keys_out_of_date {
            self.key_refresh.wake();
        }
        install_health_refresh(
            &self.health_cache,
            prior_publish,
            prior_publish_failure,
            snapshot,
        );
    }
}

#[cfg(test)]
mod tests;
