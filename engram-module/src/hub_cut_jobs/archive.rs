use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File},
    io::{self, Seek},
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc, Mutex},
};

use engram_core::{
    archive_file::{
        self, AccountKey, ArchiveLabel, ArchiveManifest, ArchiveReader, OpenKey, Protection,
        SealProtection, WriteError,
    },
    cut::CutItem,
    durability::{directory_barrier, flush_writer},
};
use engram_store::{
    archives::{
        ArchiveJobState, ArchiveSealProtection, ArchiveSealRequest, ArchiveSource,
        ARCHIVE_NO_SENDING_BOX,
    },
    CutState, EngramStore, EngramStoreError, SealSessionCut,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use super::{
    door_store, handoff, manifest_items, source_row, upload_retry::UploadRetries, wait_at_most,
    DoorResult, STEP_UNAVAILABLE,
};
use crate::{
    archive::{
        archive_seal_account,
        cleanup::{self, CleanupError, Paths},
        tickets::{self, Purpose, Refusal, TicketKey},
        unknown,
    },
    cut_ops,
    keystore::Keystore,
    session_door, EngramState,
};

type Id = [u8; 16];

#[derive(Clone, Copy)]
enum Work {
    Write(Id),
    Resume(Id),
}

impl Work {
    fn id(self) -> Id {
        match self {
            Self::Write(id) | Self::Resume(id) => id,
        }
    }
}

#[derive(Default)]
pub(super) struct Writer {
    ready: Mutex<VecDeque<Work>>,
    deferred: Mutex<Deferred>,
    wake: Notify,
    #[cfg(test)]
    attempts: std::sync::atomic::AtomicUsize,
}

/// Archives whose history or keys could not be read, each waiting out its own
/// delay.
#[derive(Default)]
struct Deferred {
    work: BTreeMap<Id, Work>,
    retries: UploadRetries,
}

impl Deferred {
    fn take_due(&mut self) -> Option<Work> {
        self.retries
            .begin_pass(&self.work.keys().copied().collect());
        let id = *self.work.keys().find(|id| self.retries.due(**id))?;
        self.work.remove(&id)
    }
}

impl Writer {
    #[cfg(test)]
    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    fn enqueue(&self, work: Work) {
        self.ready.lock().unwrap().push_back(work);
        self.wake.notify_one();
    }

    fn defer(&self, work: Work) {
        let mut deferred = self.deferred.lock().unwrap();
        deferred.retries.defer(work.id());
        deferred.work.insert(work.id(), work);
    }

    /// Someone asked for this archive again: try it without waiting out the
    /// delay an earlier failure set.
    fn retry_now(&self, id: Id) {
        self.deferred.lock().unwrap().retries.retry_now(id);
        self.wake.notify_one();
    }

    async fn next(&self) -> Work {
        loop {
            if let Some(work) = self.ready.lock().unwrap().pop_front() {
                return work;
            }
            let delay = {
                let mut deferred = self.deferred.lock().unwrap();
                if let Some(work) = deferred.take_due() {
                    return work;
                }
                deferred.retries.until_next()
            };
            match delay {
                Some(delay) => wait_at_most(&self.wake, delay).await,
                None => self.wake.notified().await,
            }
        }
    }
}

pub(crate) fn unavailable_step(method: &str) -> Value {
    json!({"error":STEP_UNAVAILABLE,"detail":{"method":method}})
}

struct TicketRefusal(Value);

impl From<Refusal> for TicketRefusal {
    fn from(refusal: Refusal) -> Self {
        Self(json!({"error":refusal.code()}))
    }
}

pub(crate) fn seal(
    state: &EngramState,
    store: &EngramStore,
    id: Id,
    items: &[CutItem],
    params: &Value,
    owner: Option<&engram_store::hub_cuts::owner::CutOwner>,
) -> DoorResult<Value> {
    let params = params
        .as_object()
        .filter(|fields| {
            fields
                .keys()
                .all(|key| matches!(key.as_str(), "ticket" | "label"))
        })
        .ok_or_else(|| session_door::invalid_field("archive"))?;
    let label = params
        .get("label")
        .and_then(|label| ArchiveLabel::deserialize(label).ok())
        .ok_or_else(|| session_door::invalid_field("archive.label"))?;
    let label_json = serde_json::to_string(&label).map_err(|_| json!({"error":"unavailable"}))?;
    let ticket = params.get("ticket").map(|value| {
        value
            .as_str()
            .ok_or(Refusal::Unknown)
            .and_then(tickets::fingerprint)
    });

    // Session lanes keep idle release from racing admission. The file lock
    // keeps the owner stable between the admission checks and the transaction.
    let floors = cut_ops::with_seal_lanes(state, items, || {
        let lock = state.hub_cuts.archive_locks.for_id(id);
        let _guard = lock.lock().unwrap();
        match ticket {
            Some(Err(_)) => {
                if store.session_cut(id).map_err(door_store)?.is_some() {
                    return Err(json!({"error":"id_reused"}));
                }
            }
            ticket => {
                let fingerprint = ticket.and_then(Result::ok);
                if let Some(SealSessionCut {
                    outcome,
                    cancelled_floors,
                }) = store
                    .replay_archive_seal(id, items, &label_json, fingerprint)
                    .map_err(door_store)?
                {
                    cut_ops::row(outcome)?;
                    state.hub_cuts.archive_writer.retry_now(id);
                    return Ok(cancelled_floors);
                }
            }
        }
        if store.archive_id_owner(id).map_err(door_store)?.is_some() {
            return Err(json!({"error":"id_reused"}));
        }
        let account = archive_seal_account(state).map_err(|_| json!({"error":"unavailable"}))?;
        if account.is_some() == ticket.is_some() {
            return Err(json!({"error":"archive_protection_unavailable"}));
        }

        let commit = |protection| {
            let request = ArchiveSealRequest {
                protection,
                label_json: &label_json,
                created_at: crate::session_wall_now_ms(),
                owner,
            };
            use session_door::transfer_start;
            let SealSessionCut {
                outcome,
                cancelled_floors,
            } = transfer_start::seal(
                state,
                store,
                id,
                items,
                |starts| {
                    #[cfg(test)]
                    transfer_start::before_commit_test_hook(starts);
                    transfer_start::with_coverage(state, |coverage| {
                        super::source::seal_store(state, store)?
                            .seal_archive_transfer(
                                id,
                                items,
                                ARCHIVE_NO_SENDING_BOX,
                                &request,
                                starts,
                                coverage,
                            )
                            .map(Some)
                            .map_err(door_store)
                    })
                },
                || {
                    super::source::seal_store(state, store)?
                        .seal_archive_session_cut(id, items, ARCHIVE_NO_SENDING_BOX, &request)
                        .map_err(door_store)
                },
            )?;
            cut_ops::row(outcome)?;
            Ok(cancelled_floors)
        };
        let floors = if let Some(account_id) = account {
            commit(ArchiveSealProtection::AccountKeys { account_id })?
        } else {
            let ticket_fingerprint = ticket
                .ok_or(Refusal::Unknown)
                .and_then(|result| result)
                .map_err(|error| TicketRefusal::from(error).0)?;
            state
                .archive_tickets
                .admit(ticket_fingerprint, Purpose::Archive, id, |_| {
                    commit(ArchiveSealProtection::Password { ticket_fingerprint })
                        .map_err(TicketRefusal)
                })
                .map_err(|error| error.0)?
        };
        // A worker can retrieve the key only after admission has bound it.
        state.hub_cuts.archive_writer.enqueue(Work::Write(id));
        Ok(floors)
    })?;

    let mut reply = status(store, id)?;
    reply["cancelledFloors"] = cut_ops::cancelled_floors(&floors);
    Ok(reply)
}

pub(crate) fn status(store: &EngramStore, id: Id) -> DoorResult<Value> {
    let source = store
        .archive_source(id)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"not_found"}))?;
    let state = match source.row.state {
        CutState::Published if source.row.archive_kept_copy || source.row.handoff_started => {
            "released"
        }
        CutState::Published => "sealed",
        CutState::Aborted => "aborted",
        _ => "pending",
    };
    let job = source.job;
    let archive_state = match job.state {
        ArchiveJobState::Written => "written",
        ArchiveJobState::Failed => "failed",
        _ => "writing",
    };
    let mut archive = json!({"state":archive_state});
    if let Some(code) = job.failure_code {
        archive["code"] = json!(code);
        cut_ops::add_sentence(&mut archive, &code, job.failure_detail.as_deref());
    }
    if let Some(detail) = job.failure_detail {
        archive["detail"] = json!(detail);
    }
    let handoff = handoff::status(
        source.row.handoff_started && !source.row.archive_kept_copy,
        &source.handoff,
    );
    Ok(json!({"state":state,"archive":archive,"handoff":handoff}))
}

pub(crate) fn release(
    state: &EngramState,
    store: &EngramStore,
    id: Id,
    keep_copy: bool,
) -> DoorResult<Value> {
    let source = store
        .archive_source(id)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"not_found"}))?;
    let items = engram_core::cut::decode_items(&source.row.items)
        .map_err(|error| json!({"error":"unavailable","message":error.to_string()}))?;
    cut_ops::with_cut_lanes(state, &items, || {
        let (outcome, ended) = store
            .release_archive_source_with_copy(id, keep_copy)
            .map_err(door_store)?;
        let row = source_row(outcome)?;
        if ended {
            state.archive_tickets.drop_cut(id);
        }
        if ended && !row.archive_kept_copy {
            for item in &items {
                state
                    .session_background
                    .verification
                    .cancel_waiting(item.session_ref);
            }
            state.hub_cuts.handoff_wake.notify_one();
        }
        Ok(json!({"outcome":"published","reservationDropped":true}))
    })
}

pub(crate) fn abort(state: &EngramState, store: &EngramStore, id: Id) -> DoorResult<Value> {
    let data_dir = state
        .keystore
        .as_ref()
        .ok_or_else(|| json!({"error":"unavailable"}))?
        .data_dir();
    let lock = state.hub_cuts.archive_locks.for_id(id);
    let _guard = lock.lock().unwrap();
    source_row(store.abort_archive_source(id).map_err(door_store)?)?;
    state.archive_tickets.drop_cut(id);
    let paths = Paths::new(&data_dir, id);
    remove_archive_files(store, id, &paths)
        .map_err(|error| json!({"error":"unavailable","message":error.to_string()}))?;
    Ok(json!({"outcome":"aborted","reservationDropped":true}))
}

fn remove_archive_files(store: &EngramStore, id: Id, paths: &Paths) -> Result<(), CleanupError> {
    let temp = cleanup::unlink(&paths.temp);
    cleanup::unlink_unowned(store, id, &paths.published)?;
    Ok(temp?)
}

/// Why no archive can be saved, restored, imported or deleted right now.
pub(crate) const CLEANUP_SENTENCE: &str = "Files left over from an interrupted archive couldn't be cleaned up, so archives can't be saved, restored or deleted yet. Backup and Restore keeps trying.";

/// Clean up what an earlier process left behind, before the daemon takes its
/// first request. If a file can't be removed or read, everything else starts
/// anyway: archive requests are refused, and `run` tries again.
pub(crate) fn clean_up_at_startup(state: &EngramState, store: &EngramStore, data_dir: &Path) {
    if let Err(error) = recover_startup(state, store, data_dir) {
        tracing::warn!(
            error = %error,
            "archives wait, because files left over from an interrupted archive could not be \
            cleaned up"
        );
        state
            .hub_cuts
            .archive_cleanup_pending
            .store(true, Ordering::Release);
    }
}

pub(crate) fn cleanup_pending(state: &EngramState) -> bool {
    state
        .hub_cuts
        .archive_cleanup_pending
        .load(Ordering::Acquire)
}

async fn finish_cleanup(state: &Arc<EngramState>, data_dir: &Arc<PathBuf>) {
    const CLEANUP: Id = [0; 16];
    let mut retries = UploadRetries::default();
    while cleanup_pending(state) {
        retries.defer(CLEANUP);
        tokio::time::sleep(retries.until_next().unwrap_or_default()).await;
        let (task, data_dir) = (Arc::clone(state), Arc::clone(data_dir));
        let cleaned = tokio::task::spawn_blocking(move || {
            recover_startup(&task, task.store.as_ref().unwrap(), &data_dir)
                .map_err(|error| error.to_string())
        })
        .await
        .unwrap_or_else(|error| Err(error.to_string()));
        match cleaned {
            Ok(()) => {
                tracing::info!("cleaned up the files left over from an interrupted archive");
                state
                    .hub_cuts
                    .archive_cleanup_pending
                    .store(false, Ordering::Release);
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "archives wait, because files left over from an interrupted archive could not \
                    be cleaned up"
                )
            }
        }
    }
}

pub(crate) fn recover_startup(
    state: &EngramState,
    store: &EngramStore,
    data_dir: &Path,
) -> Result<(), CleanupError> {
    let locks = &state.hub_cuts.archive_locks;
    cleanup::sweep_temps(data_dir, locks)?;
    crate::archive::import::recover(state, store, data_dir)?;
    cleanup::sweep_given_up(data_dir, locks, store)?;
    let mut resume = Vec::new();
    for id in store.writing_archive_ids()? {
        let lock = locks.for_id(id);
        let _guard = lock.lock().unwrap();
        let Some(source) = store.writing_archive_source(id)? else {
            continue;
        };
        match source.job.protection {
            ArchiveSealProtection::Password { .. } => {
                store.fail_archive_write(id, "interrupted", None)?;
                let paths = Paths::new(data_dir, id);
                remove_archive_files(store, id, &paths).map_err(CleanupError::at(&paths.folder))?;
            }
            ArchiveSealProtection::AccountKeys { .. } => resume.push(id),
        }
    }
    // Only now: after an error above, a later run goes through all of them
    // again.
    for id in resume {
        state.hub_cuts.archive_writer.enqueue(Work::Resume(id));
    }
    Ok(())
}

enum Keys {
    Account {
        account_id: Id,
        epoch: u32,
        master_key: Zeroizing<[u8; 32]>,
    },
    Password(Arc<TicketKey>),
}

impl Keys {
    fn for_write(
        state: &EngramState,
        id: Id,
        protection: ArchiveSealProtection,
    ) -> Result<Self, Failure> {
        match protection {
            ArchiveSealProtection::AccountKeys { account_id } => {
                let ks = archive_enrollment(state, account_id, "write")?;
                ks.require_current_bmks()
                    .map_err(|_| Failure::Verify("write"))?;
                let (epoch, master_key) = ks.write_key().ok_or(Failure::Verify("write"))?;
                Ok(Self::Account {
                    account_id,
                    epoch,
                    master_key: Zeroizing::new(master_key),
                })
            }
            ArchiveSealProtection::Password { ticket_fingerprint } => state
                .archive_tickets
                .bound_key(ticket_fingerprint, id)
                .map(Self::Password)
                .map_err(|_| Failure::Interrupted(None)),
        }
    }

    fn seal(&self) -> SealProtection<'_> {
        match self {
            Self::Account {
                account_id,
                epoch,
                master_key,
            } => SealProtection::AccountKeys(AccountKey {
                account_id: *account_id,
                epoch: *epoch,
                master_key,
            }),
            Self::Password(key) => SealProtection::Password {
                params: key.params,
                wrap_key: &key.wrap_key,
            },
        }
    }

    fn open(&self) -> OpenKey<'_> {
        match self.seal() {
            SealProtection::AccountKeys(key) => OpenKey::AccountKeys(Some(key)),
            SealProtection::Password { wrap_key, .. } => OpenKey::PasswordKey(wrap_key),
        }
    }
}

fn archive_enrollment(
    state: &EngramState,
    account_id: Id,
    step: &'static str,
) -> Result<Keystore, Failure> {
    state
        .keystore
        .as_ref()
        .map_or(Ok(None), |keystore| keystore.load())
        .map_err(|error| {
            if crate::state::keys_can_load_later(&error) {
                Failure::Retry(crate::enrollment_load_failure(error).1)
            } else {
                Failure::Verify(step)
            }
        })?
        .filter(|ks| ks.is_cloud_enrollment() && ks.account_id == account_id)
        .ok_or(Failure::Interrupted(Some("account")))
}

enum Failure {
    DiskFull,
    Verify(&'static str),
    Interrupted(Option<&'static str>),
    Source(&'static str),
    /// The history is in the cloud backup, which no longer lists this computer.
    Removed,
    Retry(String),
}

impl Failure {
    /// The index has no complete range for a sealed stream any more.
    fn index(error: super::UploadStop) -> Self {
        match error {
            super::UploadStop::Failed {
                code: code @ ("cut_range_not_local" | "cut_history_lost"),
                ..
            } => Self::Source(code),
            _ => Self::Verify("write"),
        }
    }

    fn io(detail: &'static str) -> impl FnOnce(io::Error) -> Self {
        move |error| {
            if let Some(source) = error.get_ref().and_then(|error| {
                error.downcast_ref::<engram_store::hub_cuts::HubSourceReadError>()
            }) {
                use engram_store::hub_cuts::HubSourceReadError;
                match source {
                    HubSourceReadError::Gone => Self::Source("cut_range_not_local"),
                    HubSourceReadError::Lost => Self::Source("cut_history_lost"),
                    HubSourceReadError::Removed => Self::Removed,
                    HubSourceReadError::Untrusted => Self::Source("cut_history_untrusted"),
                    HubSourceReadError::Mismatch => Self::Source("cut_digest_mismatch"),
                    HubSourceReadError::Unavailable(message) => Self::Retry(message.clone()),
                    HubSourceReadError::Store(_) => Self::Verify(detail),
                }
            } else if error.kind() == io::ErrorKind::StorageFull {
                Self::DiskFull
            } else {
                Self::Verify(detail)
            }
        }
    }

    fn outcome(&self) -> (&'static str, Option<&'static str>) {
        match *self {
            Self::DiskFull => ("disk_full", None),
            Self::Verify(step) => ("verify_failed", Some(step)),
            Self::Interrupted(detail) => ("interrupted", detail),
            Self::Source(code) => (code, None),
            Self::Removed => ("cut_history_lost", Some(cut_ops::NOT_IN_BACKUP)),
            Self::Retry(_) => unreachable!("a read that can succeed later fails no archive"),
        }
    }
}

struct VerifiedFile {
    size: u64,
    sha256: [u8; 32],
}

fn verify_file(
    mut file: File,
    id: Id,
    keys: impl FnOnce(Protection) -> Result<Keys, Failure>,
) -> Result<VerifiedFile, Failure> {
    let reader = ArchiveReader::read_header(&mut file, Some(id))
        .map_err(|_| Failure::Verify("read_back"))?;
    let keys = keys(reader.header().protection)?;
    reader
        .open(keys.open())
        .and_then(|mut archive| archive.verify_all())
        .map_err(|_| Failure::Verify("read_back"))?;
    file.rewind().map_err(Failure::io("read_back"))?;
    let mut sha256 = Sha256::new();
    let size = io::copy(&mut file, &mut sha256).map_err(Failure::io("read_back"))?;
    Ok(VerifiedFile {
        size,
        sha256: sha256.finalize().into(),
    })
}

struct Attempt {
    id: Id,
    paths: Paths,
    temp_created: bool,
    published: bool,
    result: Result<Option<VerifiedFile>, Failure>,
}

struct WriteHooks<S, P> {
    sync_temp: S,
    sync_folder: fn(&Path) -> io::Result<()>,
    before_read_back: P,
    #[cfg(test)]
    before_stream_frame: fn(),
}

impl<S, P> WriteHooks<S, P> {
    fn new(sync_temp: S, before_read_back: P) -> Self {
        Self {
            sync_temp,
            sync_folder: directory_barrier,
            before_read_back,
            #[cfg(test)]
            before_stream_frame: || {},
        }
    }
}

impl Attempt {
    fn start(
        state: &EngramState,
        store: &EngramStore,
        data_dir: &Path,
        work: Work,
        hooks: WriteHooks<impl FnOnce(&File) -> io::Result<()>, impl FnOnce(&Path)>,
    ) -> Result<Option<Self>, EngramStoreError> {
        let id = work.id();
        let Some(source) = store.writing_archive_source(id)? else {
            return Ok(None);
        };
        let mut attempt = Self {
            id,
            paths: Paths::new(data_dir, id),
            temp_created: false,
            published: false,
            result: Ok(None),
        };
        attempt.result = match work {
            Work::Write(_) => attempt.write(state, store, &source, hooks),
            Work::Resume(_) => attempt.resume(state, store, &source, hooks),
        };
        Ok(Some(attempt))
    }

    fn resume(
        &mut self,
        state: &EngramState,
        store: &EngramStore,
        source: &ArchiveSource,
        hooks: WriteHooks<impl FnOnce(&File) -> io::Result<()>, impl FnOnce(&Path)>,
    ) -> Result<Option<VerifiedFile>, Failure> {
        let ArchiveSealProtection::AccountKeys { account_id } = source.job.protection else {
            return Err(Failure::Interrupted(None));
        };
        let lock = state.hub_cuts.archive_locks.for_id(self.id);
        let file = {
            let _guard = lock.lock().unwrap();
            if !still_writing(store, self.id, "read_back")? {
                return Ok(None);
            }
            match File::open(&self.paths.published) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                result => {
                    // This writing job still owns the name, so it must clean
                    // up the file even if opening it fails.
                    self.published = true;
                    Some(result.map_err(Failure::io("read_back"))?)
                }
            }
        };
        let Some(file) = file else {
            return self.write(state, store, source, hooks);
        };
        let ks = archive_enrollment(state, account_id, "read_back")?;
        // A crash can leave the link visible without having synced its directory.
        (hooks.sync_folder)(&self.paths.folder).map_err(Failure::io("fsync"))?;
        verify_file(file, self.id, |protection| {
            let Protection::AccountKeys {
                account_id: header_account,
                epoch,
            } = protection
            else {
                return Err(Failure::Verify("read_back"));
            };
            if header_account != account_id {
                return Err(Failure::Verify("read_back"));
            }
            let master_key = ks
                .bmk_for_epoch(epoch)
                .ok_or(Failure::Verify("read_back"))?;
            Ok(Keys::Account {
                account_id,
                epoch,
                master_key: Zeroizing::new(master_key),
            })
        })
        .map(Some)
    }

    fn write(
        &mut self,
        state: &EngramState,
        store: &EngramStore,
        source: &ArchiveSource,
        hooks: WriteHooks<impl FnOnce(&File) -> io::Result<()>, impl FnOnce(&Path)>,
    ) -> Result<Option<VerifiedFile>, Failure> {
        let id = self.id;
        let items = manifest_items(store, &source.row).map_err(Failure::index)?;
        let keys = Keys::for_write(state, id, source.job.protection)?;
        let label =
            serde_json::from_str(&source.job.label_json).map_err(|_| Failure::Verify("write"))?;
        let manifest = ArchiveManifest::new(id, items, label);
        let lock = state.hub_cuts.archive_locks.for_id(id);
        let mut file = {
            let _guard = lock.lock().unwrap();
            if !still_writing(store, id, "write")? {
                return Ok(None);
            }
            fs::create_dir_all(self.paths.temp.parent().unwrap()).map_err(Failure::io("write"))?;
            let file = File::create_new(&self.paths.temp).map_err(Failure::io("write"))?;
            self.temp_created = true;
            file
        };
        let mut reader = super::source::Reader::default();
        let mut stream_index = None;
        archive_file::write_archive(
            &mut file,
            &manifest,
            source.job.created_at,
            keys.seal(),
            |item, range| {
                #[cfg(test)]
                (hooks.before_stream_frame)();
                if stream_index != Some(item.index) {
                    stream_index = Some(item.index);
                    reader = super::source::Reader::default();
                }
                reader
                    .frame(
                        Some(state),
                        store,
                        item.session_ref,
                        &item.stream,
                        engram_store::HubFrameRange {
                            cut_id: id,
                            floor: item.floor,
                            chaining: item.midstate.chaining,
                            tail: &item.midstate.tail,
                            records: &item.records,
                        },
                        range,
                    )
                    .map_err(io::Error::other)
            },
        )
        .map_err(|error| match error {
            WriteError::Io(error) => Failure::io("write")(error),
            _ => Failure::Verify("write"),
        })?;
        (hooks.sync_temp)(&file).map_err(Failure::io("fsync"))?;
        drop(file);

        let file = {
            let _guard = lock.lock().unwrap();
            if !still_writing(store, id, "publish")? {
                return Ok(None);
            }
            fs::hard_link(&self.paths.temp, &self.paths.published)
                .map_err(Failure::io("publish"))?;
            self.published = true;
            cleanup::unlink(&self.paths.temp).map_err(Failure::io("publish"))?;
            self.temp_created = false;
            (hooks.sync_folder)(&self.paths.folder).map_err(Failure::io("fsync"))?;
            // Open the published name before releasing the lock. A later
            // unlink cannot redirect verification to another owner's file.
            File::open(&self.paths.published).map_err(Failure::io("read_back"))?
        };
        (hooks.before_read_back)(&self.paths.published);
        verify_file(file, id, |_| Ok(keys)).map(Some)
    }

    fn settle(&self, state: &EngramState, store: &EngramStore) -> Result<(), CleanupError> {
        let lock = state.hub_cuts.archive_locks.for_id(self.id);
        let _guard = lock.lock().unwrap();
        let finished = match &self.result {
            Ok(Some(file)) => {
                let finished = store.finish_archive_write(self.id, file.size, file.sha256)?;
                if finished {
                    tracing::info!(
                        archive_id = %crate::hex16(&self.id),
                        file_bytes = file.size,
                        "wrote and checked an archive"
                    );
                }
                finished
            }
            Ok(None) | Err(Failure::Retry(_)) => false,
            Err(error) => {
                let (code, detail) = error.outcome();
                store.fail_archive_write(self.id, code, detail)?;
                tracing::error!(
                    archive_id = %crate::hex16(&self.id),
                    code,
                    detail,
                    "an archive could not be written"
                );
                false
            }
        };
        let temp = if self.temp_created {
            cleanup::unlink(&self.paths.temp)
        } else {
            Ok(())
        };
        // Only a file that nobody owns goes. An attempt that will be tried
        // again leaves its job writing, and that job owns the complete file.
        // After a lost race the ID may already belong to an import. Never
        // remove that owner's file, even if this job published the same name.
        if self.published && !finished {
            cleanup::unlink_unowned(store, self.id, &self.paths.published)?;
        }
        Ok(temp?)
    }
}

fn still_writing(store: &EngramStore, id: Id, step: &'static str) -> Result<bool, Failure> {
    store
        .writing_archive_source(id)
        .map(|row| row.is_some())
        .map_err(|_| Failure::Verify(step))
}

#[cfg(test)]
pub(crate) fn write_and_observe_temp_for_test(
    state: &EngramState,
    data_dir: &Path,
    id: Id,
    observe: impl FnOnce(&Path),
) {
    let store = state.store.as_ref().unwrap();
    let sync_temp = |file: &File| {
        flush_writer(file)?;
        observe(&Paths::new(data_dir, id).temp);
        Ok(())
    };
    Attempt::start(
        state,
        store,
        data_dir,
        Work::Write(id),
        WriteHooks::new(sync_temp, |_: &Path| {}),
    )
    .unwrap()
    .unwrap()
    .settle(state, store)
    .unwrap();
}

pub(super) async fn run(state: &Arc<EngramState>, data_dir: &Path) {
    let data_dir = Arc::new(PathBuf::from(data_dir));
    finish_cleanup(state, &data_dir).await;
    tokio::join!(
        write_archives(state, &data_dir),
        add_unknown_archives(state, &data_dir)
    );
}

async fn write_archives(state: &Arc<EngramState>, data_dir: &Arc<PathBuf>) {
    loop {
        let work = state.hub_cuts.archive_writer.next().await;
        if run_work(state, data_dir, work).await {
            state.hub_cuts.archive_writer.defer(work);
        }
    }
}

/// Take the files into the archive list that the local database doesn't know.
/// Each is read as a whole for its checksum, so this runs once after the start,
/// one file after the other. What fails stays in the folder for the next start.
async fn add_unknown_archives(state: &Arc<EngramState>, data_dir: &Arc<PathBuf>) {
    let (task, folder) = (Arc::clone(state), Arc::clone(data_dir));
    let found = tokio::task::spawn_blocking(move || {
        unknown::find(&folder, task.store.as_ref().unwrap()).map_err(|error| error.to_string())
    })
    .await
    .unwrap_or_else(|error| Err(error.to_string()));
    let found = match found {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not look for archive files that are missing in the list"
            );
            return;
        }
    };
    for id in found {
        let (task, folder) = (Arc::clone(state), Arc::clone(data_dir));
        let added = tokio::task::spawn_blocking(move || {
            let locks = &task.hub_cuts.archive_locks;
            unknown::add(&folder, locks, task.store.as_ref().unwrap(), id)
                .map_err(|error| error.to_string())
        })
        .await
        .unwrap_or_else(|error| Err(error.to_string()));
        match added {
            Ok(false) => {}
            Ok(true) => tracing::info!(
                archive_id = %crate::hex16(&id),
                "added an archive file to the list that the local database didn't know"
            ),
            Err(error) => tracing::warn!(
                archive_id = %crate::hex16(&id),
                error = %error,
                "an archive file that the local database doesn't know could not be read; it stays \
                in the folder, but it is not in the list"
            ),
        }
    }
}

async fn run_work(state: &Arc<EngramState>, data_dir: &Arc<PathBuf>, work: Work) -> bool {
    #[cfg(test)]
    state
        .hub_cuts
        .archive_writer
        .attempts
        .fetch_add(1, Ordering::SeqCst);
    let attempt = loop {
        let state = Arc::clone(state);
        let data_dir = Arc::clone(data_dir);
        match tokio::task::spawn_blocking(move || {
            Attempt::start(
                &state,
                state.store.as_ref().unwrap(),
                &data_dir,
                work,
                WriteHooks::new(flush_writer, |_: &Path| {}),
            )
        })
        .await
        {
            Ok(Ok(attempt)) => break attempt,
            Ok(Err(error)) => {
                // Tried every second for as long as the database cannot be read.
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = %error,
                        "an archive waits, because the local database could not be read"
                    );
                }
            }
            Err(error) => {
                tracing::error!(error = %error, "writing an archive stopped unexpectedly");
                break None;
            }
        }
        tokio::time::sleep(super::Duration::from_secs(1)).await;
    };
    let Some(mut attempt) = attempt else {
        return false;
    };
    let retry = if let Err(Failure::Retry(message)) = &attempt.result {
        tracing::warn!(detail = %message, "an archive could not be written yet; trying again");
        true
    } else {
        false
    };
    // Retry only the journal and cleanup if they fail. The same cut must
    // not create a second file because its completion transaction failed.
    loop {
        let state = Arc::clone(state);
        match tokio::task::spawn_blocking(move || {
            let result = attempt.settle(&state, state.store.as_ref().unwrap());
            (attempt, result)
        })
        .await
        {
            Ok((_, Ok(()))) => return retry,
            Ok((pending, Err(error))) => {
                // Tried every second for as long as the result cannot be saved.
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = %error,
                        "could not save the result of an archive yet; trying again"
                    );
                }
                attempt = pending;
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "saving the result of an archive stopped unexpectedly"
                );
                return false;
            }
        }
        tokio::time::sleep(super::Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests;
