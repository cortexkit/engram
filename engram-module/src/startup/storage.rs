use std::{path::PathBuf, sync::Arc, time::Duration};

use cortexkit_store::{LeaseError, StoreError};
use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use engram_module::causes::{Observations, OuterCode};
use engram_store::{EngramStore, EngramStoreError, LogLimit};
use rusqlite::ErrorCode;
use serde_json::{json, Value};
use subc_protocol::{session::HealthStatus, Frame, ModuleHelloAckBody};
use tokio::sync::mpsc;

use crate::{
    backup_wipe, doctor, hub_cut_jobs, keystore, operator_confirm, restore_runtime, EngramState,
    ModuleError,
};

pub(crate) const DAMAGED: &str = "store_damaged";
const RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Damaged,
    Busy,
    Full,
    Permission,
    Io,
}

#[derive(Default)]
pub(crate) struct RetrySchedule {
    busy_attempts: usize,
}

impl RetrySchedule {
    pub(crate) fn after(&mut self, failure: &StoreFailure) -> Option<Duration> {
        self.delay(failure.kind)
    }

    fn delay(&mut self, kind: Kind) -> Option<Duration> {
        const BUSY_DELAYS: [u64; 7] = [1, 1, 2, 2, 4, 4, 8];
        match kind {
            Kind::Damaged => None,
            Kind::Busy => {
                // The old process may still hold the database lock as it exits.
                // Retry quickly so a normal restart doesn't hold off new requests.
                let delay = BUSY_DELAYS.get(self.busy_attempts).copied();
                self.busy_attempts += usize::from(delay.is_some());
                Some(delay.map_or(RETRY, Duration::from_secs))
            }
            Kind::Full | Kind::Permission | Kind::Io => {
                self.busy_attempts = 0;
                Some(RETRY)
            }
        }
    }
}

pub(crate) struct StoreFailure {
    kind: Kind,
    path: String,
    detail: String,
}

impl StoreFailure {
    fn new(path: String, error: EngramStoreError) -> Self {
        let detail = error.to_string();
        let kind = if error.is_startup_damage() {
            Kind::Damaged
        } else {
            match &error {
                EngramStoreError::Store(StoreError::StorageFull(_)) => Kind::Full,
                EngramStoreError::Store(StoreError::Lease(LeaseError::Held { .. })) => Kind::Busy,
                EngramStoreError::Store(
                    StoreError::Io(error) | StoreError::Lease(LeaseError::Io(error)),
                ) => match error.kind() {
                    std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::ReadOnlyFilesystem => Kind::Permission,
                    std::io::ErrorKind::StorageFull => Kind::Full,
                    _ => Kind::Io,
                },
                EngramStoreError::Db(error) => match error.sqlite_error_code() {
                    Some(ErrorCode::DiskFull) => Kind::Full,
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Kind::Busy,
                    Some(ErrorCode::PermissionDenied | ErrorCode::ReadOnly) => Kind::Permission,
                    _ => Kind::Io,
                },
                EngramStoreError::Store(StoreError::Migration(message)) => {
                    wait_named(message).unwrap_or(Kind::Damaged)
                }
                EngramStoreError::Store(StoreError::Backend(message)) => {
                    match wait_named(message) {
                        Some(Kind::Io)
                            if std::fs::metadata(&path)
                                .is_ok_and(|meta| meta.permissions().readonly()) =>
                        {
                            Kind::Permission
                        }
                        Some(kind) => kind,
                        None => Kind::Io,
                    }
                }
                _ => Kind::Io,
            }
        };
        Self { kind, path, detail }
    }

    fn damaged(&self) -> bool {
        self.kind == Kind::Damaged
    }

    fn summary(&self, local_only: bool) -> &'static str {
        match self.kind {
            Kind::Damaged => open_damage_sentence(local_only),
            Kind::Busy => "Backup and Restore is waiting for its database to become available. It tries again by itself.",
            Kind::Full => "Backup and Restore is waiting for free space on the disk that holds its database. It tries again by itself.",
            Kind::Permission => "Backup and Restore is waiting for permission to open its database. It tries again by itself.",
            Kind::Io => "Backup and Restore is waiting until its database can be read and written. It tries again by itself.",
        }
    }

    fn log(&self) {
        static LIMIT: LogLimit = LogLimit::new();
        if LIMIT.allow() {
            tracing::warn!(
                damaged = self.damaged(),
                "the local database could not be opened"
            );
        }
    }
}

fn wait_named(message: &str) -> Option<Kind> {
    // cortexkit-store preserves corruption and full disk as variants but
    // erases the other SQLite codes. Recognize which kind of wait SQLite reports.
    let message = message.to_ascii_lowercase();
    if message.contains("no space left") || message.contains("disk is full") {
        Some(Kind::Full)
    } else if message.contains("locked") || message.contains("busy") {
        Some(Kind::Busy)
    } else if message.contains("permission")
        || message.contains("access is denied")
        || message.contains("readonly")
        || message.contains("read-only")
    {
        Some(Kind::Permission)
    } else if message.contains("unable to open")
        || message.contains("i/o")
        || message.contains("io error")
    {
        Some(Kind::Io)
    } else {
        None
    }
}

fn open_damage_sentence(local_only: bool) -> &'static str {
    if local_only {
        "The database of Backup and Restore is damaged, so nothing is backed up right now. It can be repaired."
    } else {
        "The database of Backup and Restore is damaged, so nothing is backed up right now. Your backups in the cloud are safe. It can be repaired."
    }
}

fn runtime_damage_sentence(local_only: bool) -> &'static str {
    if local_only {
        "The database of Backup and Restore is damaged. New backups may fail. It can be repaired."
    } else {
        "The database of Backup and Restore is damaged. New backups may fail. Your backups in the cloud are safe. It can be repaired."
    }
}

impl EngramState {
    pub(crate) fn store_health_report(&self) -> Option<crate::health::HealthReport> {
        if let Some(started) = self.store_open_started_at {
            let sentence = if started.elapsed() < Duration::from_secs(60) {
                "Starting up."
            } else {
                "Starting up. A large database can take a few minutes."
            };
            return Some(crate::health::HealthReport {
                status: HealthStatus::Ok,
                detail: sentence.into(),
                summary: Some(sentence.into()),
                metrics: json!({}),
                causes: Vec::new(),
                last_saved_at: None,
            });
        }
        let (damaged, sentence, detail) =
            self.store_health_issue(self.local_only_for_store_health())?;
        let code = if damaged { DAMAGED } else { "store_waiting" };
        Some(crate::health::HealthReport {
            status: if damaged {
                HealthStatus::Failing
            } else {
                HealthStatus::Degraded
            },
            detail,
            summary: Some(sentence.into()),
            metrics: json!({
                "storeReady": self.store.is_some(),
                "backupProblem": {"code": code, "sentence": sentence},
            }),
            causes: engram_module::causes::entry(
                None,
                Some(OuterCode::Classified(code)),
                Observations::default(),
                None,
            )
            .into_iter()
            .collect(),
            last_saved_at: None,
        })
    }

    /// The parts that write chats send again what is missing, and the next backup
    /// reads everything anew. So nobody has to do anything about it, and it only
    /// stands in the numbers and the log.
    pub(crate) fn report_lost_commits(&self, report: &mut crate::health::HealthReport) {
        if self
            .store
            .as_ref()
            .is_some_and(EngramStore::lost_commits_seen)
        {
            report.metrics["storeLostCommits"] = true.into();
        }
    }

    pub(crate) fn absent_store_damage(&self) -> Option<&'static str> {
        self.store_failure
            .as_ref()
            .filter(|failure| failure.damaged())?;
        debug_assert!(self.store.is_none());
        Some(open_damage_sentence(self.local_only_for_store_health()))
    }

    pub(crate) fn store_damage_sentence(&self) -> Option<&'static str> {
        self.absent_store_damage().or_else(|| {
            self.open_store_is_damaged()
                .then(|| runtime_damage_sentence(self.local_only_for_store_health()))
        })
    }

    fn open_store_is_damaged(&self) -> bool {
        use std::sync::atomic::Ordering;

        if self.store_check_damage.load(Ordering::Acquire) {
            return true;
        }
        if !self.store.as_ref().is_some_and(EngramStore::damage_seen) {
            return false;
        }
        // A regular SQLite call can find damage before the daily scan does.
        // Leave the same note before health sends the person to the doctor.
        if let Some(dir) = self
            .store_path
            .as_deref()
            .and_then(|path| std::path::Path::new(path).parent())
        {
            doctor::repair::notice_damage(dir);
        }
        self.store_check_damage.store(true, Ordering::Release);
        true
    }

    pub(crate) fn absent_store_door_refusal(&self) -> Option<Value> {
        // Existing chat modules treat an unknown refusal as final and would
        // stop submitting records until they themselves restart.
        Some(json!({"error":"unavailable", "cause":DAMAGED, "message":self.absent_store_damage()?}))
    }

    fn store_health_issue(&self, local_only: bool) -> Option<(bool, &'static str, String)> {
        if let Some(failure) = &self.store_failure {
            return Some((
                failure.damaged(),
                failure.summary(local_only),
                format!("{}: {}", failure.path, failure.detail),
            ));
        }
        if !self.open_store_is_damaged() {
            return None;
        }
        let path = self.store_path.as_deref().unwrap_or("store.db");
        Some((
            true,
            runtime_damage_sentence(local_only),
            format!("{path}: SQLite reported database damage"),
        ))
    }

    fn local_only_for_store_health(&self) -> bool {
        self.health_cache
            .read()
            .is_ok_and(|snap| snap.local_only_enrollment)
    }
}

pub(super) fn data_dir(descriptor: Option<&StorageDescriptor>) -> Option<PathBuf> {
    match &descriptor?.backend {
        StorageBackend::Sqlite { path } => std::path::Path::new(path)
            .parent()
            .map(std::path::Path::to_path_buf),
        _ => None,
    }
}

#[derive(Clone)]
pub(crate) struct Startup {
    descriptor: Option<StorageDescriptor>,
    data_dir: Option<PathBuf>,
    connection_file_path: PathBuf,
    writer: mpsc::Sender<Frame>,
    negotiated_ver: u8,
    subc_ops: Vec<String>,
    machine: Option<String>,
    started_at: std::time::Instant,
}

impl Startup {
    pub(crate) fn new(
        ack: ModuleHelloAckBody,
        config: &super::ModuleConfig,
        writer: mpsc::Sender<Frame>,
        started_at: std::time::Instant,
    ) -> Result<Self, ModuleError> {
        let descriptor = ack
            .storage
            .map(serde_json::from_value)
            .transpose()
            .map_err(ModuleError::Json)?;
        let data_dir = data_dir(descriptor.as_ref());
        Ok(Self {
            descriptor,
            data_dir,
            connection_file_path: config.connection_file_path.clone(),
            writer,
            negotiated_ver: ack.negotiated_ver,
            subc_ops: ack.subc_ops,
            machine: ack.machine_id,
            started_at,
        })
    }

    pub(crate) fn data_dir(&self) -> Option<PathBuf> {
        self.data_dir.clone()
    }

    pub(crate) fn start_damaged_copy_expiry(&self) -> Option<tokio::task::JoinHandle<()>> {
        let descriptor = self.descriptor.clone()?;
        let data = self.data_dir.clone()?;
        Some(crate::background_task(
            "damaged database copy expiry",
            (descriptor, data),
            |(descriptor, data)| async move {
                let mut days = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
                days.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    days.tick().await;
                    let descriptor = descriptor.clone();
                    let data = data.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        doctor::repair::expire(&descriptor, &data, std::time::SystemTime::now())
                    })
                    .await;
                    match result {
                        Ok(Ok(count)) if count > 0 => {
                            tracing::info!(count, "expired damaged database copies were deleted")
                        }
                        Ok(Ok(_)) => (),
                        _ => tracing::warn!("could not delete expired damaged database copies"),
                    }
                }
            },
        ))
    }

    pub(crate) fn attempt(
        &self,
        delay: Duration,
    ) -> tokio::task::JoinHandle<Result<Arc<EngramState>, ModuleError>> {
        let startup = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            tokio::task::spawn_blocking(move || startup.prepare())
                .await
                .map_err(|error| ModuleError::Message(format!("store startup panicked: {error}")))
        })
    }

    pub(crate) fn warming(&self) -> Arc<EngramState> {
        let mut state = self.state(None, None, None, None);
        state.store_open_started_at = Some(tokio::time::Instant::now());
        Arc::new(state)
    }

    fn path(&self) -> Option<&str> {
        match &self.descriptor.as_ref()?.backend {
            StorageBackend::Sqlite { path } => Some(path),
            _ => None,
        }
    }

    fn prepare(&self) -> Arc<EngramState> {
        let Some(descriptor) = &self.descriptor else {
            let state = Arc::new(self.state(None, None, None, None));
            state.refresh_startup_health_cache();
            return state;
        };
        let mut keystore = self
            .data_dir
            .as_ref()
            .map(|dir| keystore::KeystoreFile::for_module(dir, &self.connection_file_path));
        if let Some(keystore) = &mut keystore {
            keystore.machine = self
                .machine
                .as_deref()
                .and_then(|id| subc_protocol::machine_id::MachineId::parse(id).ok());
        }
        let store = EngramStore::open(descriptor).and_then(|store| {
            store.recover_hub_source_uploads()?;
            Ok(store)
        });
        let (store, failure, catalog_write_error) = match store {
            Ok(store) => {
                if let Some(dir) = &self.data_dir {
                    if doctor::repair::has_damage_note(dir)
                        && crate::store_check::quick_check_passes(self.path())
                    {
                        doctor::repair::clear_damage_note(dir);
                    }
                    doctor::compact_at_startup(&store, dir);
                }
                let catalog_error = self
                    .data_dir
                    .as_deref()
                    .and_then(super::catalog::initialize_catalog);
                if let Some(keystore) = &mut keystore {
                    super::repair_private_data(Some(&store), keystore);
                }
                (Some(store), None, catalog_error)
            }
            Err(error) => {
                let failure = StoreFailure::new(self.path().unwrap_or("store.db").into(), error);
                failure.log();
                if failure.damaged() {
                    if let Some(dir) = &self.data_dir {
                        doctor::repair::notice_damage(dir);
                    }
                }
                (None, Some(failure), None)
            }
        };
        let state = self.state(store, failure, keystore, catalog_write_error);
        if let Some(store) = &state.store {
            if let Err((code, detail)) = state.clear_replaced_records() {
                tracing::error!(code = %code, detail = %detail,
                    "could not clear the records of this computer's earlier place in the backup");
            }
            backup_wipe::settle_adopted_wipe(&state);
            if let Some(dir) = &self.data_dir {
                hub_cut_jobs::archive::clean_up_at_startup(&state, store, dir);
            }
        }
        state.refresh_startup_health_cache();
        state.refresh_hub_cut_delete_count();
        Arc::new(state)
    }

    fn state(
        &self,
        store: Option<EngramStore>,
        store_failure: Option<StoreFailure>,
        keystore: Option<keystore::KeystoreFile>,
        catalog_write_error: Option<String>,
    ) -> EngramState {
        EngramState {
            operator: operator_confirm::Connection::new(&self.subc_ops),
            restore_preview: restore_runtime::preview::Runtime::registered(),
            confirmed_restore: restore_runtime::confirmed::Runtime::registered(
                self.writer.clone(),
                self.negotiated_ver,
                &self.subc_ops,
            ),
            settings: Default::default(),
            signals: Default::default(),
            store,
            store_failure,
            store_path: self.path().map(str::to_owned),
            store_check_damage: Default::default(),
            store_open_started_at: None,
            keystore,
            catalog_write_error,
            retired_cache_warnings: Default::default(),
            connection_file_path: self.connection_file_path.clone(),
            #[cfg(test)]
            repo_roots_override: Default::default(),
            run_slot: Default::default(),
            active_run: Default::default(),
            backup_jobs: Default::default(),
            backup_request_keys: Default::default(),
            unrecovered_restore_runs: Default::default(),
            restore_recovery_failures: Default::default(),
            restore_cleanup_pending: Default::default(),
            restore_recovery_ambiguities: Default::default(),
            #[cfg(test)]
            run_acquisitions: Default::default(),
            #[cfg(test)]
            capture_environment_derivations: Default::default(),
            #[cfg(test)]
            verify_cloud_override: Default::default(),
            health_cache: Default::default(),
            backup_usage_cache: Default::default(),
            backup_activity: Default::default(),
            backup_browse_cache: Default::default(),
            process_started_at: self.started_at.into(),
            backup_setup: Default::default(),
            backup_join_incoming: Default::default(),
            membership: Default::default(),
            key_change: Default::default(),
            account_removal: Default::default(),
            key_refresh: Default::default(),
            replacement: Default::default(),
            capture_failure_gate: Default::default(),
            in_flight_ops: Default::default(),
            session_lane: Default::default(),
            session_handoff_fence: Default::default(),
            session_progress_health: Default::default(),
            session_background: Default::default(),
            fragment_deletions: Default::default(),
            session_door_stale_head: Default::default(),
            hub_cuts: Default::default(),
            archive_tickets: Default::default(),
            session_routes: Default::default(),
            management_routes: Default::default(),
            request_budget: Default::default(),
            offsets_watches: Default::default(),
            session_door_metrics: Default::default(),
            repo_listing_cache: Default::default(),
            journal_summaries: Default::default(),
            #[cfg(test)]
            repo_piece_decode_count: Default::default(),
            consecutive_stale_dedup_self_heals: Default::default(),
            unreadable_waiting_backups: Default::default(),
            upload_outage: Default::default(),
            readiness_refusal: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_retries_are_fast_then_settle_to_thirty_seconds() {
        let mut schedule = RetrySchedule::default();
        for seconds in [1, 1, 2, 2, 4, 4, 8, 30, 30] {
            assert_eq!(
                schedule.delay(Kind::Busy),
                Some(Duration::from_secs(seconds))
            );
        }
    }

    #[test]
    fn other_waits_keep_the_slow_cadence_and_damage_never_retries() {
        let mut schedule = RetrySchedule::default();
        for (kind, sentence) in [
            (Kind::Full, "Backup and Restore is waiting for free space on the disk that holds its database. It tries again by itself."),
            (Kind::Permission, "Backup and Restore is waiting for permission to open its database. It tries again by itself."),
            (Kind::Io, "Backup and Restore is waiting until its database can be read and written. It tries again by itself."),
        ] {
            let failure = StoreFailure { kind, path: "store.db".into(), detail: String::new() };
            assert_eq!(failure.summary(false), sentence);
            assert_eq!(schedule.after(&failure), Some(Duration::from_secs(30)));
        }
        assert_eq!(schedule.delay(Kind::Damaged), None);
    }
}
