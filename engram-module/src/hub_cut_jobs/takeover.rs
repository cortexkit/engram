use std::{
    future::Future,
    path::Path,
    sync::{Arc, Condvar},
};

use engram_core::{
    hub_cut::{FrameOpener, SealedKey, SealedKeyError},
    session_index::RunningSha256,
};
use engram_store::{
    EngramStoreError, HubImportItem, HubManifestInstall, HubTakeover, HubTakeoverFailure,
    HubTakeoverPhase, HubTakeoverRequest, ReleasedCutOutcome,
};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::hub_objects::{HubImportSource, ImportObjectSource, ObjectRef};
use crate::session_door::invalid_field;

#[path = "restore.rs"]
mod restore;
mod retry;
mod spool;
pub(crate) use spool::DISK_MARGIN;

pub(crate) use restore::start as start_restore;

const SPOOL_FOLDER: &str = "hub-import";

#[cfg(test)]
tokio::task_local! {
    static OBSERVE_SPOOL: Box<dyn Fn(&Path) + Send + Sync>;
}

struct PreparedManifest {
    key: zeroize::Zeroizing<[u8; 32]>,
    items: Arc<[ManifestItem]>,
    hub_object: Option<ObjectRef>,
}

#[derive(Default)]
pub(super) struct ActiveImport {
    running: Mutex<Option<([u8; 16], CancellationToken)>>,
    done: Condvar,
    deferred_manifests: Mutex<BTreeMap<[u8; 16], PreparedManifest>>,
    retries: Arc<Mutex<retry::StreamRetries>>,
}

impl ActiveImport {
    fn start(&self, id: [u8; 16]) -> ImportGuard<'_> {
        let cancel = CancellationToken::new();
        *self.running.lock().unwrap() = Some((id, cancel.clone()));
        ImportGuard {
            active: self,
            cancel,
        }
    }

    fn stop(&self, id: [u8; 16]) {
        let running = self.running.lock().unwrap();
        if let Some((_, cancel)) = running.as_ref().filter(|(cut, _)| *cut == id) {
            cancel.cancel();
            let (_running, waited) = self
                .done
                .wait_timeout_while(running, Duration::from_secs(30), |running| {
                    running.as_ref().is_some_and(|(cut, _)| *cut == id)
                })
                .unwrap();
            if waited.timed_out() {
                tracing::warn!(
                    move_id = %crate::hex16(&id),
                    "receiving a session was cancelled, but its last step is still running after \
                    30 seconds"
                );
            }
        }
        self.deferred_manifests.lock().unwrap().remove(&id);
        self.retries.lock().unwrap().forget_cut(id);
    }

    fn take_manifest(&self, id: [u8; 16]) -> Option<PreparedManifest> {
        self.deferred_manifests.lock().unwrap().remove(&id)
    }

    fn defer_manifest(&self, id: [u8; 16], cancel: &CancellationToken, prepared: PreparedManifest) {
        let mut deferred = self.deferred_manifests.lock().unwrap();
        if !cancel.is_cancelled() {
            deferred.insert(id, prepared);
        }
    }
}

struct ImportGuard<'a> {
    active: &'a ActiveImport,
    cancel: CancellationToken,
}

impl ImportGuard<'_> {
    fn defer_stream(&self, id: [u8; 16], index: usize) -> Result<()> {
        let mut retries = self.active.retries.lock().unwrap();
        if self.cancel.is_cancelled() {
            return Err(Stop::Closed);
        }
        retries.defer(id, index);
        Ok(())
    }
}

impl Drop for ImportGuard<'_> {
    fn drop(&mut self) {
        *self.active.running.lock().unwrap() = None;
        self.active.done.notify_all();
    }
}

fn import_item(item: &ManifestItem) -> HubImportItem<'_> {
    HubImportItem {
        index: item.index,
        session_ref: item.session_ref,
        stream: &item.stream,
        end_offset: item.end_offset,
        digest: item.digest,
        floor: item.floor,
        chaining: item.midstate.chaining,
        tail: &item.midstate.tail,
        records: &item.records,
        seq_head: item.seq_head,
    }
}

pub(crate) fn start(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
    params: &Value,
    own_box_id: impl FnOnce() -> DoorResult<[u8; 16]>,
) -> DoorResult<Value> {
    fn field<const N: usize>(params: &Value, name: &str) -> DoorResult<[u8; N]> {
        params[name]
            .as_str()
            .and_then(wire_hex::decode)
            .ok_or_else(|| invalid_field(name))
    }
    let request = HubTakeoverRequest {
        author: field(params, "author")?,
        manifest_sha256: field(params, "manifestSha256")?,
        sealed_key: SealedKey::from_hex(
            params["sealedKey"]
                .as_str()
                .ok_or_else(|| invalid_field("sealedKey"))?,
        )
        .map_err(sealed_key_refusal)?
        .to_bytes(),
    };
    if store.hub_source_cut(id).map_err(door_store)?.is_some() {
        return Err(super::step_unavailable());
    }
    let receiver = match store.hub_takeover(id).map_err(door_store)? {
        Some(job) => job.receiver,
        None => own_box_id()?,
    };
    let job = store
        .start_hub_takeover(id, &request, receiver)
        .map_err(|error| match error {
            EngramStoreError::Conflict(conflict) if conflict.reason == "invalid_request" => {
                invalid_field("author")
            }
            EngramStoreError::Conflict(conflict) if conflict.reason == "id_reused" => {
                json!({"error":"id_reused"})
            }
            error => door_store(error),
        })?;
    Ok(start_reply(state, &job))
}

fn start_reply(state: &EngramState, job: &HubTakeover) -> Value {
    if job.phase == HubTakeoverPhase::Importing
        && job
            .failure
            .as_ref()
            .is_none_or(HubTakeoverFailure::retryable)
    {
        state.hub_cuts.takeover_wake.notify_one();
    }
    let phase = phase(job);
    let failure = job.failure.as_ref().filter(|_| phase == "failed");
    json!({"takeover":phase,"index":failure.and_then(|v| v.index),
        "code":failure.map(|v| &v.code),"detail":failure.and_then(|v| v.detail.as_ref())})
}

fn phase(job: &HubTakeover) -> &'static str {
    match job.phase {
        HubTakeoverPhase::Taken | HubTakeoverPhase::Accepted | HubTakeoverPhase::Released => {
            "taken"
        }
        HubTakeoverPhase::Aborted => "aborted",
        HubTakeoverPhase::Importing if job.failure.is_some() => "failed",
        HubTakeoverPhase::Importing => "in_progress",
    }
}

pub(crate) fn status(job: &HubTakeover) -> Value {
    let phase = phase(job);
    let verified = job.manifest_verified;
    let takeover = match phase {
        "aborted" => json!({"state":phase,"manifestVerified":verified}),
        "failed" => {
            let failure = job.failure.as_ref().expect("failed phase has a failure");
            json!({"state":phase,"manifestVerified":verified,"index":failure.index,"code":failure.code,"detail":failure.detail})
        }
        _ => {
            let streams: Vec<_> = job.imported.iter().enumerate().map(|(index, imported)| {
                json!({"index":index,"state":if *imported {"imported"} else {"pending"}})
            }).collect();
            json!({"state":phase,"manifestVerified":verified,"streams":streams})
        }
    };
    json!({"state":if verified {"sealed"} else {"pending"},"takeover":takeover})
}

fn call_error(error: EngramStoreError) -> Value {
    match &error {
        EngramStoreError::Conflict(conflict) => json!({"error":conflict.reason}),
        _ => door_store(error),
    }
}

pub(crate) fn abort(state: &EngramState, store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    store.abort_hub_takeover(id).map_err(call_error)?;
    // The phase transaction prevents any in-flight blocking store operation
    // from committing late, even if teardown takes longer than the door waits.
    state.hub_cuts.importing.stop(id);
    state.archive_tickets.drop_cut(id);
    Ok(json!({"outcome":"aborted","reservationDropped":true}))
}

pub(crate) fn accept(store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    let lifted = store.accept_hub_takeover(id).map_err(call_error)?;
    Ok(json!({"lifted":lifted.iter().map(crate::hex16).collect::<Vec<_>>()}))
}

pub(crate) fn release(state: &EngramState, store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    let restore = store
        .archive_restore_link(id)
        .map_err(door_store)?
        .is_some();
    let outcome = match store.release_hub_takeover(id).map_err(call_error)? {
        ReleasedCutOutcome::Published => {
            if !restore {
                state.hub_cuts.delete_wake.notify_one();
            }
            "published"
        }
        ReleasedCutOutcome::Aborted => "aborted",
    };
    if restore {
        state.archive_tickets.drop_cut(id);
    }
    Ok(json!({"outcome":outcome,"reservationDropped":true}))
}

fn readable(job: &HubTakeover) -> bool {
    matches!(
        job.phase,
        HubTakeoverPhase::Importing | HubTakeoverPhase::Taken | HubTakeoverPhase::Accepted
    )
}

pub(crate) fn manifest(store: &EngramStore, job: &HubTakeover) -> DoorResult<Value> {
    if !readable(job) || !job.manifest_verified {
        return Err(json!({"error":"cut_not_published"}));
    }
    let floors = store.hub_receiver_read_floors(job).map_err(door_store)?;
    Ok(crate::cut_ops::read_view(
        job.request.author,
        job.items.iter().zip(floors),
    ))
}

pub(crate) fn read(
    store: &EngramStore,
    job: &HubTakeover,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> DoorResult<Value> {
    let mut reply = read_import(store, job, session_ref, stream, from, limit)?;
    if let Some(link) = store.archive_restore_link(job.id).map_err(door_store)? {
        reply["sourceCutId"] = json!(crate::hex16(&link.archive_id));
    }
    Ok(reply)
}

fn read_import(
    store: &EngramStore,
    job: &HubTakeover,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> DoorResult<Value> {
    if !readable(job) {
        return Err(json!({"error":"cut_takeover_closed"}));
    }
    let pending = || {
        json!({"error":if job.incomplete_refusal() == "cut_takeover_closed" {
            "cut_takeover_closed"
        } else {
            "cut_import_pending"
        }})
    };
    if !job.manifest_verified {
        return Err(pending());
    }
    let (item, imported) = job
        .items
        .iter()
        .zip(&job.imported)
        .find(|(item, _)| item.session_ref == session_ref && item.stream == stream)
        .ok_or_else(|| json!({"error":"cut_item_missing"}))?;
    if !imported {
        return Err(pending());
    }
    if from > item.end_offset {
        return Err(json!({"error":"offset_out_of_range","streamEnd":item.end_offset}));
    }
    // An imported [0, 0) has no WAL rows. The manifest supplies its digest,
    // and verification only accepts the canonical SHA-256 state at floor 0.
    if item.end_offset == 0 {
        return Ok(
            json!({"bytes":"","fromOffset":0,"endOffset":0,"streamEnd":0,
            "digest":crate::hex_bytes(&item.digest),"floor":0,
            "midstate":Midstate { chaining: RunningSha256::new().chaining_value(), tail: Vec::new() }}),
        );
    }
    let to = from.saturating_add(limit as u64).min(item.end_offset);
    let range = store
        .read_hub_receiver_range(job.id, item, from..to)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"unavailable"}))?;
    if from < range.floor {
        return Err(json!({"error":"below_floor","floor":range.floor}));
    }
    Ok(
        json!({"bytes":crate::hex_bytes(&range.bytes),"fromOffset":from,"endOffset":to,
        "streamEnd":item.end_offset,"digest":crate::hex_bytes(&item.digest),"floor":range.floor,
        "midstate":Midstate { chaining: range.chaining, tail: range.tail }}),
    )
}

#[derive(Debug)]
enum Stop {
    Closed,
    Deferred,
    HubUnavailable,
    Failure(HubTakeoverFailure),
}

type Result<T> = std::result::Result<T, Stop>;

impl Stop {
    fn code(code: &str) -> Self {
        Self::Failure(HubTakeoverFailure {
            index: None,
            code: code.into(),
            detail: None,
        })
    }

    fn at(self, index: usize) -> Self {
        match self {
            Self::Failure(mut failure) => {
                failure.index = Some(index);
                Self::Failure(failure)
            }
            stop => stop,
        }
    }

    fn defer(step: &'static str, error: impl std::fmt::Display) -> Self {
        // Some of these steps are tried again within seconds.
        static LIMIT: crate::LogLimit = crate::LogLimit::new();
        if LIMIT.allow() {
            tracing::warn!(
                step_code = crate::logging::step_code(step),
                error = %error,
                "receiving a session is put off; trying again"
            );
        }
        Self::Deferred
    }
}

impl From<HubError> for Stop {
    fn from(error: HubError) -> Self {
        Self::code(match error {
            HubError::NotFound => "cut_object_missing",
            HubError::NotGranted => "hub_not_granted",
            HubError::VerifyFailed => "verify_failed",
            HubError::MessageTooLarge => "hub_message_too_large",
            HubError::StorageRefused | HubError::Unavailable => return Self::HubUnavailable,
        })
    }
}

impl From<hub_keys::KeyFailure> for Stop {
    fn from(error: hub_keys::KeyFailure) -> Self {
        Self::Failure(HubTakeoverFailure {
            index: None,
            code: error.code.into(),
            detail: error.detail,
        })
    }
}

impl From<engram_core::hub_cut::Error> for Stop {
    fn from(_: engram_core::hub_cut::Error) -> Self {
        Self::code("verify_failed")
    }
}

impl From<EngramStoreError> for Stop {
    fn from(error: EngramStoreError) -> Self {
        if error.is_sqlite_disk_full() {
            return Self::code("receiver_disk_full");
        }
        if let EngramStoreError::Conflict(conflict) = &error {
            if matches!(conflict.reason, "cut_import_conflict" | "verify_failed") {
                return Self::code(conflict.reason);
            }
        }
        Self::defer("journal", error)
    }
}

fn live(store: &EngramStore, id: [u8; 16]) -> Result<()> {
    if store.hub_takeover_running(id)? {
        Ok(())
    } else {
        Err(Stop::Closed)
    }
}

async fn retry_hub<T, F: std::future::Future<Output = Result<T>>>(
    store: &EngramStore,
    id: [u8; 16],
    cancel: &CancellationToken,
    mut attempt: impl FnMut() -> F,
) -> Result<T> {
    // Give a lost hub link time to reconnect before reporting a failed move.
    // Each attempt owns its download and any partial spool.
    let mut backoff = [1, 4, 15].into_iter();
    loop {
        live(store, id)?;
        match attempt().await {
            Err(Stop::HubUnavailable) => {
                live(store, id)?;
                let Some(seconds) = backoff.next() else {
                    return Err(Stop::code("hub_unavailable"));
                };
                cancellable(cancel, tokio::time::sleep(Duration::from_secs(seconds))).await?;
            }
            result => return result,
        }
    }
}

async fn cancellable<T>(cancel: &CancellationToken, io: impl Future<Output = T>) -> Result<T> {
    cancel.run_until_cancelled(io).await.ok_or(Stop::Closed)
}

#[derive(Clone, Copy)]
struct ImportIds {
    job_id: [u8; 16],
    // Archive frames are bound to the archive, not the cut restoring it.
    frame_id: [u8; 16],
}

async fn receive_manifest(
    store: &EngramStore,
    source: &dyn ImportObjectSource,
    ids: ImportIds,
    key: &[u8; 32],
    cancel: &CancellationToken,
) -> Result<(Vec<u8>, Option<ObjectRef>)> {
    let object = cancellable(cancel, source.get(ObjectIndex::Manifest)).await??;
    let mut download = spool::Download::new(object)?;
    let mut opener = FrameOpener::new(key, &ids.frame_id, ObjectIndex::Manifest);
    let mut bytes = Vec::new();
    while let Some((wire, last)) = cancellable(cancel, download.next()).await?? {
        live(store, ids.job_id)?;
        bytes.extend(opener.open_frame(&wire, last)?);
    }
    opener.finish()?;
    Ok((bytes, download.hub_object()))
}

async fn verify_manifest(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
    manifest_items: Arc<[ManifestItem]>,
    hub_object: Option<ObjectRef>,
) -> Result<()> {
    let sessions: BTreeSet<_> = manifest_items.iter().map(|i| i.session_ref).collect();
    let lanes: Vec<_> = sessions
        .iter()
        .map(|id| state.session_lane_for(*id))
        .collect();
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        let _guards = lanes
            .iter()
            .map(|lane| match lane.try_lock() {
                Ok(guard) => Ok(guard),
                Err(std::sync::TryLockError::WouldBlock) => Err(Stop::Deferred),
                Err(std::sync::TryLockError::Poisoned(error)) => {
                    lane.clear_poison();
                    Err(Stop::defer("container upload lane", error))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let items: Vec<_> = manifest_items.iter().map(import_item).collect();
        let name = hub_object.map(|object| object.to_string());
        match store.install_hub_manifest(id, &items, name.as_deref())? {
            HubManifestInstall::Ready => Ok(()),
            HubManifestInstall::CompactionInFlight => Err(Stop::Deferred),
            HubManifestInstall::Closed => Err(Stop::Closed),
        }
    })
    .await
    .map_err(|error| Stop::defer("manifest verification task", error))?
}

struct ImportContext<'a, F> {
    root: &'a Path,
    free_space: F,
    guard: &'a ImportGuard<'a>,
    staged: bool,
}

fn check_staged_space(
    store: &EngramStore,
    id: [u8; 16],
    items: &[ManifestItem],
    context: &ImportContext<'_, impl Fn(&Path) -> std::io::Result<u64>>,
    hub: bool,
) -> Result<bool> {
    let manifest: Vec<_> = items.iter().map(import_item).collect();
    let Some((database, bytes, pending, started)) = store.staged_takeover_space(id, &manifest)?
    else {
        return Ok(false);
    };
    let spool_bytes = if hub {
        pending
            .iter()
            .map(|&index| spool::maximum_wire_size(items[index].plain_length))
            .max()
            .unwrap_or(0)
    } else {
        0
    };
    spool::check_import_space(
        &database,
        context.root,
        bytes,
        spool_bytes,
        &context.free_space,
    )
    .map_err(|error| match started {
        Some(index) => error.at(index),
        None => error,
    })?;
    store.clear_takeover_disk_failure(id)?;
    Ok(true)
}

async fn finish_parts(store: &EngramStore, id: [u8; 16]) -> Result<()> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || store.finish_hub_takeover_parts(id))
        .await
        .map_err(|error| Stop::defer("session part task", error))??;
    Ok(())
}

async fn import_stream(
    store: &EngramStore,
    source: &dyn ImportObjectSource,
    ids: ImportIds,
    items: Arc<[ManifestItem]>,
    index: usize,
    key: &zeroize::Zeroizing<[u8; 32]>,
    context: &ImportContext<'_, impl Fn(&Path) -> std::io::Result<u64>>,
) -> Result<()> {
    let ImportIds { job_id, frame_id } = ids;
    let cancel = &context.guard.cancel;
    let item = &items[index];
    let object = cancellable(cancel, source.get(ObjectIndex::Stream(index))).await??;
    let mut download = spool::Download::new(object)?;
    live(store, job_id)?;
    download.check_stream_length(item.plain_length)?;
    let needed = if context.staged {
        download.size()
    } else {
        spool::disk_needed(download.size())
    };
    let (spool, mut file) =
        spool::Spool::create(context.root, job_id, needed, &context.free_space)?;
    if !context.staged {
        store.clear_takeover_disk_failure(job_id)?;
    }
    let mut opener = FrameOpener::new(key, &frame_id, ObjectIndex::Stream(index));
    let mut running = item.running_at_floor()?;
    let mut frame = cancellable(cancel, download.next()).await??;
    while let Some((wire, last)) = frame {
        // Start one ordered read while verifying and writing the previous
        // frame. The next sequence is known only after its predecessor lands.
        let next = async { cancellable(cancel, download.next()).await? };
        let write = async {
            live(store, job_id)?;
            running.update(&opener.open_frame(&wire, last)?);
            spool::write_frame(&mut file, &wire).await
        };
        (frame, ()) = tokio::try_join!(biased; next, write)?;
    }
    opener.finish()?;
    if running.len() != item.end_offset || running.finish() != item.digest {
        return Err(Stop::code("verify_failed"));
    }
    spool::finish(file).await?;
    #[cfg(test)]
    let _ = OBSERVE_SPOOL.try_with(|observe| observe(context.root));

    let store = store.clone();
    let key = key.clone();
    let name = download.hub_object().map(|object| object.to_string());
    let size = download.size();
    let retries = Arc::clone(&context.guard.active.retries);
    tokio::task::spawn_blocking(move || {
        let item = &items[index];
        let imported = store.import_hub_takeover_stream_with_progress(
            job_id,
            &import_item(item),
            name.as_deref(),
            crate::session::writer::MAX_RECORD_BYTES,
            || spool.reader(&key, frame_id, index, size),
            || retries.lock().unwrap().progress(job_id, index),
        )?;
        if imported {
            Ok(())
        } else {
            Err(Stop::Closed)
        }
    })
    .await
    .map_err(|error| Stop::defer("stream import task", error))?
}

async fn hub_takeover(
    state: &EngramState,
    store: &EngramStore,
    access: &impl TakeoverAccess,
    job: &HubTakeover,
    context: &ImportContext<'_, impl Fn(&Path) -> std::io::Result<u64>>,
) -> Result<()> {
    live(store, job.id)?;
    let ids = ImportIds {
        job_id: job.id,
        frame_id: job.id,
    };
    let cancel = &context.guard.cancel;
    let connect = || async { Ok(cancellable(cancel, access.objects()).await??) };
    let active = context.guard.active;
    let identity = CutIdentity {
        cut_id: job.id,
        author_box: job.request.author,
        receiver_box: job.receiver,
    };
    let sealed = SealedKey::from_bytes(&job.request.sealed_key).map_err(|error| match error {
        SealedKeyError::Malformed => Stop::code("verify_failed"),
        SealedKeyError::UnsupportedScheme => Stop::Failure(HubTakeoverFailure {
            index: None,
            code: "invalid_request".into(),
            detail: Some(json!({"field":"sealedKey","message":error.to_string()})),
        }),
    })?;
    let mut hub = None;
    let prepared = match active.take_manifest(job.id) {
        Some(prepared) => prepared,
        None => {
            let key = cancellable(cancel, access.open_key(&sealed, &identity)).await??;
            let objects = retry_hub(store, job.id, cancel, connect).await?;
            hub = Some(objects);
            let source = HubImportSource {
                hub: objects,
                identity,
                key: &sealed,
            };
            let (manifest, hub_object) = retry_hub(store, job.id, cancel, || async {
                let (bytes, object) = receive_manifest(store, &source, ids, &key, cancel).await?;
                Ok((
                    Manifest::decode(&bytes, &identity, &job.request.manifest_sha256)?,
                    object,
                ))
            })
            .await?;
            PreparedManifest {
                key,
                items: manifest.items.into(),
                hub_object,
            }
        }
    };
    let result = verify_manifest(
        state,
        store,
        job.id,
        Arc::clone(&prepared.items),
        prepared.hub_object.clone(),
    )
    .await;
    if matches!(result, Err(Stop::Deferred)) {
        active.defer_manifest(job.id, cancel, prepared);
        return result;
    }
    result?;
    let PreparedManifest { items, key, .. } = prepared;
    let staged = check_staged_space(store, job.id, &items, context, true)?;
    let context = ImportContext {
        staged,
        root: context.root,
        free_space: &context.free_space,
        guard: context.guard,
    };
    for index in pending_streams(job, context.guard, items.len()) {
        if staged {
            check_staged_space(store, job.id, &items, &context, true)?;
        }
        let objects = match hub {
            Some(objects) => objects,
            None => {
                let objects = retry_hub(store, job.id, cancel, connect).await?;
                hub = Some(objects);
                objects
            }
        };
        let source = HubImportSource {
            hub: objects,
            identity,
            key: &sealed,
        };
        let result = retry_hub(store, job.id, cancel, || {
            import_stream(
                store,
                &source,
                ids,
                Arc::clone(&items),
                index,
                &key,
                &context,
            )
        })
        .await;
        stream_result(job.id, context.guard, index, result)?;
    }
    finish_parts(store, job.id).await
}

fn pending_streams<'a>(
    job: &'a HubTakeover,
    guard: &'a ImportGuard<'_>,
    count: usize,
) -> impl Iterator<Item = usize> + 'a {
    (0..count).filter(move |&index| {
        job.imported.get(index) != Some(&true)
            && guard.active.retries.lock().unwrap().due(job.id, index)
    })
}

fn stream_result(
    id: [u8; 16],
    guard: &ImportGuard<'_>,
    index: usize,
    result: Result<()>,
) -> Result<()> {
    match result {
        Err(Stop::Deferred) => guard.defer_stream(id, index),
        result => result.map_err(|stop| stop.at(index)),
    }
}

fn log_takeover_failure(id: [u8; 16], failure: &HubTakeoverFailure) {
    let move_id = crate::hex16(&id);
    let detail = failure.detail.as_ref().map(ToString::to_string);
    if failure.retryable() {
        tracing::warn!(
            move_id = %move_id,
            code = %failure.code,
            detail,
            "receiving sessions was interrupted; trying again"
        );
    } else {
        tracing::error!(
            move_id = %move_id,
            code = %failure.code,
            detail,
            "receiving sessions failed"
        );
    }
}

pub(super) async fn tick(
    state: &EngramState,
    store: &EngramStore,
    access: &impl TakeoverAccess,
    spool_root: &Path,
    free_space: impl Fn(&Path) -> std::io::Result<u64>,
) -> std::result::Result<bool, EngramStoreError> {
    let active = &state.hub_cuts.importing;
    let jobs = store.running_hub_takeovers()?;
    let had_work = !jobs.is_empty();
    for id in jobs {
        let importing = active.start(id);
        let Some(job) = store.hub_takeover(id)? else {
            continue;
        };
        if job.manifest_verified
            && job.imported.contains(&false)
            && !active.retries.lock().unwrap().has_due(&job)
        {
            continue;
        }
        let context = ImportContext {
            root: spool_root,
            free_space: &free_space,
            guard: &importing,
            staged: false,
        };
        let result = match store.archive_restore_link(id)? {
            Some(link) => restore::import(state, store, &job, &link, &context).await,
            None => hub_takeover(state, store, access, &job, &context).await,
        };
        match result {
            Err(Stop::Failure(failure)) => {
                // The refusal reaches the move driver through cut.status; log it too so
                // a stopped move can be diagnosed on this computer. Codes and
                // details here are engram's own, never key material.
                log_takeover_failure(id, &failure);
                if let Err(error) = store.fail_hub_takeover(id, &failure) {
                    // A full database may not even have room for the failure status.
                    if let Some(index) = failure.index {
                        let _ = importing.defer_stream(id, index);
                    }
                    return Err(error);
                }
                if !failure.retryable() {
                    active.retries.lock().unwrap().forget_cut(id);
                }
            }
            Err(Stop::Closed) => active.retries.lock().unwrap().forget_cut(id),
            Ok(()) if matches!(store.hub_takeover_running(id), Ok(false)) => {
                tracing::info!(
                    move_id = %crate::hex16(&id),
                    "received sessions from another computer or an archive"
                );
            }
            _ => {}
        }
    }
    Ok(had_work)
}

pub(super) async fn run(state: &EngramState, store: &EngramStore, data_dir: &Path) {
    let spool_root = data_dir.join(SPOOL_FOLDER);
    // No spool survives a process restart: a partial download must be fetched
    // again, and completed or abandoned jobs have no use for their ciphertext.
    spool::sweep(&spool_root);
    loop {
        let access = LiveHub {
            state,
            consumer: OnceCell::new(),
            objects: OnceCell::new(),
        };
        let had_work = match tick(state, store, &access, &spool_root, |path: &Path| {
            fs4::available_space(path)
        })
        .await
        {
            Ok(had_work) => had_work,
            Err(error) => {
                // A database fault lasts, and this loop runs every few seconds.
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = %error,
                        "receiving sessions waits, because the local database could not be \
                        used"
                    );
                }
                true
            }
        };
        super::wait_for_work(&state.hub_cuts.takeover_wake, had_work).await;
    }
}

#[cfg(test)]
pub(crate) async fn import_and_observe_spool_for_test(
    state: &EngramState,
    data_dir: &Path,
    observe: impl Fn(&Path) + Send + Sync + 'static,
) {
    let access = LiveHub {
        state,
        consumer: OnceCell::new(),
        objects: OnceCell::new(),
    };
    OBSERVE_SPOOL
        .scope(
            Box::new(observe),
            tick(
                state,
                state.store.as_ref().unwrap(),
                &access,
                &data_dir.join(SPOOL_FOLDER),
                |path: &Path| fs4::available_space(path),
            ),
        )
        .await
        .unwrap();
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod source_tests {
    use super::*;
    use crate::hub_cut_jobs::tests::{setup, A, SESSION};
    use crate::hub_objects::ImportObject;
    use cortexkit_store_types::StorageBackend;

    struct LocalSource {
        manifest: Vec<u8>,
        stream: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl ImportObjectSource for LocalSource {
        async fn get(&self, index: ObjectIndex) -> std::result::Result<ImportObject, HubError> {
            let frame = match index {
                ObjectIndex::Manifest => self.manifest.clone(),
                ObjectIndex::Stream(0) => self.stream.clone(),
                ObjectIndex::Stream(_) => return Err(HubError::NotFound),
            };
            Ok(ImportObject {
                wire_len: frame.len() as u64,
                frame_count: 1,
                hub_object: None,
                chunks: Box::pin(futures_util::stream::iter([Ok(frame)])),
            })
        }
    }

    #[tokio::test]
    async fn local_source_uses_frame_id_but_imports_under_job_id() {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let ids = ImportIds {
            job_id: [4; 16],
            frame_id: [5; 16],
        };
        let key = zeroize::Zeroizing::new([6; 32]);
        let identity = CutIdentity {
            cut_id: ids.frame_id,
            author_box: [1; 16],
            receiver_box: [2; 16],
        };
        let payload = b"local stream";
        let manifest = Manifest::new(
            identity,
            vec![ManifestItem {
                digest: Sha256::digest(payload).into(),
                end_offset: payload.len() as u64,
                floor: 0,
                index: 0,
                midstate: Midstate {
                    chaining: RunningSha256::new().chaining_value(),
                    tail: vec![],
                },
                plain_length: payload.len() as u64,
                records: vec![(1, payload.len() as u64)],
                seq_head: 1,
                session_ref: SESSION,
                stream: A.into(),
            }],
        )
        .encode()
        .unwrap();
        let request = HubTakeoverRequest {
            author: identity.author_box,
            manifest_sha256: Sha256::digest(&manifest).into(),
            sealed_key: vec![0; 81],
        };
        store
            .start_hub_takeover(ids.job_id, &request, identity.receiver_box)
            .unwrap();
        let frame = |index, plain: &[u8]| {
            hub_cut::seal_frames(&key, &ids.frame_id, index, plain)
                .next()
                .unwrap()
                .unwrap()
        };
        let source = LocalSource {
            manifest: frame(ObjectIndex::Manifest, &manifest),
            stream: frame(ObjectIndex::Stream(0), payload),
        };
        let guard = state.hub_cuts.importing.start(ids.job_id);
        let (bytes, hub_object) = receive_manifest(store, &source, ids, &key, &guard.cancel)
            .await
            .unwrap();
        let items: Arc<[_]> = Manifest::decode(&bytes, &identity, &request.manifest_sha256)
            .unwrap()
            .items
            .into();
        for _ in 0..2 {
            verify_manifest(
                &state,
                store,
                ids.job_id,
                Arc::clone(&items),
                hub_object.clone(),
            )
            .await
            .unwrap();
        }
        let free_space = |_: &Path| Ok(u64::MAX);
        let context = ImportContext {
            root: &dir.0,
            free_space: &free_space,
            guard: &guard,
            staged: false,
        };
        import_stream(store, &source, ids, items, 0, &key, &context)
            .await
            .unwrap();
        let job = store.hub_takeover(ids.job_id).unwrap().unwrap();
        assert_eq!(job.phase, HubTakeoverPhase::Taken);
        assert_eq!(job.imported, [true]);
        let StorageBackend::Sqlite { path } = descriptor.backend else {
            unreachable!()
        };
        let db = rusqlite::Connection::open(path).unwrap();
        let receipts: i64 = db
            .query_row(
                "SELECT count(*) FROM session_hub_object_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipts, 0);
    }
}
