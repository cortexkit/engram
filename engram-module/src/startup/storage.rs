use std::{path::PathBuf, sync::Arc, time::Duration};

use cortexkit_store::{LeaseError, StoreError};
use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use engram_store::{EngramStore, EngramStoreError, LogLimit};
use rusqlite::ErrorCode;
use serde_json::{json, Value};
use subc_protocol::{session::HealthStatus, ModuleHelloAckBody};

use crate::{
    backup_wipe, doctor, hub_cut_jobs, keystore, operator_confirm, EngramState, ModuleError,
};

pub(crate) const DAMAGED: &str = "store_damaged";
pub(crate) const RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Damaged,
    Busy,
    Full,
    Permission,
    Io,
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

    pub(crate) fn damaged(&self) -> bool {
        self.kind == Kind::Damaged
    }

    fn summary(&self, local_only: bool) -> &'static str {
        match self.kind {
            Kind::Damaged => damage_sentence(local_only),
            Kind::Busy => "Backup and Restore is waiting for its database to become available. It will try again in 30 seconds.",
            Kind::Full => "Backup and Restore is waiting for free space on the disk that holds its database. It will try again in 30 seconds.",
            Kind::Permission => "Backup and Restore is waiting for permission to open its database. It will try again in 30 seconds.",
            Kind::Io => "Backup and Restore is waiting until its database can be read and written. It will try again in 30 seconds.",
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
    // erases the other SQLite codes. Match the names only to explain the wait.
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

fn damage_sentence(local_only: bool) -> &'static str {
    if local_only {
        "The database of Backup and Restore is damaged, so nothing is backed up right now. Run `ck doctor`."
    } else {
        "The database of Backup and Restore is damaged, so nothing is backed up right now. Your backups in the cloud are safe. Run `ck doctor`."
    }
}

impl EngramState {
    pub(crate) fn store_health_report(&self) -> Option<crate::health::HealthReport> {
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
            causes: Vec::new(),
            last_saved_at: None,
        })
    }

    pub(crate) fn absent_store_damage(&self) -> Option<&'static str> {
        self.store_failure
            .as_ref()
            .filter(|failure| failure.damaged())?;
        debug_assert!(self.store.is_none());
        Some(damage_sentence(self.local_only_for_store_health()))
    }

    pub(crate) fn store_damage_sentence(&self) -> Option<&'static str> {
        self.absent_store_damage().or_else(|| {
            self.store.as_ref().filter(|store| store.damage_seen())?;
            Some(damage_sentence(self.local_only_for_store_health()))
        })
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
        self.store.as_ref().filter(|store| store.damage_seen())?;
        let path = self.store_path.as_deref().unwrap_or("store.db");
        Some((
            true,
            damage_sentence(local_only),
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
    subc_ops: Vec<String>,
    machine: Option<String>,
    started_at: std::time::Instant,
}

impl Startup {
    pub(crate) fn new(
        ack: ModuleHelloAckBody,
        config: &super::ModuleConfig,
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
            subc_ops: ack.subc_ops,
            machine: ack.machine_id,
            started_at,
        })
    }

    pub(crate) fn data_dir(&self) -> Option<PathBuf> {
        self.data_dir.clone()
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
        Arc::new(self.state(None, None, None, None))
    }

    fn path(&self) -> Option<&str> {
        match &self.descriptor.as_ref()?.backend {
            StorageBackend::Sqlite { path } => Some(path),
            _ => None,
        }
    }

    fn prepare(&self) -> Arc<EngramState> {
        let Some(descriptor) = &self.descriptor else {
            let state = self.warming();
            state.refresh_startup_health_cache();
            return state;
        };
        let mut keystore = self
            .data_dir
            .as_ref()
            .map(|dir| keystore::KeystoreFile::for_module(dir, &self.connection_file_path));
        if let Some(keystore) = &mut keystore {
            keystore.machine = self.machine.as_deref().and_then(|id| id.parse().ok());
        }
        let store = EngramStore::open(descriptor).and_then(|store| {
            store.recover_hub_source_uploads()?;
            Ok(store)
        });
        let (store, failure, catalog_write_error) = match store {
            Ok(store) => {
                if let Some(dir) = &self.data_dir {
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
            settings: Default::default(),
            signals: Default::default(),
            store,
            store_failure,
            store_path: self.path().map(str::to_owned),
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
            key_refresh: Default::default(),
            replacement: Default::default(),
            capture_failure_gate: Default::default(),
            in_flight_ops: Default::default(),
            session_lane: Default::default(),
            session_handoff_fence: Default::default(),
            session_progress_health: Default::default(),
            session_background: Default::default(),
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
            upload_outage: Default::default(),
            readiness_refusal: Default::default(),
        }
    }
}
