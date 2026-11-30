use std::{
    future::Future,
    path::Path,
    sync::{Arc, Condvar},
};

use engram_core::{
    agent_sync::CutBody,
    hub_cut::{FrameOpener, SealedKey},
    session_index::RunningSha256,
};
use engram_store::{
    EngramStoreError, HubImportItem, HubManifestInstall, HubTakeover, HubTakeoverFailure,
    HubTakeoverPhase, HubTakeoverRequest, ReleasedCutOutcome,
};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::cloud_cut::invalid_field;

mod retry;
mod spool;

struct PreparedManifest {
    key: zeroize::Zeroizing<[u8; 32]>,
    manifest: Arc<Manifest>,
    token: ChunkToken,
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
                eprintln!(
                    "hub takeover {}: abort committed but import teardown timed out",
                    crate::hex16(&id)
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
        sealed_key: field(params, "sealedKey")?,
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
    if job.phase == HubTakeoverPhase::Importing
        && job
            .failure
            .as_ref()
            .is_none_or(HubTakeoverFailure::retryable)
    {
        state.hub_cuts.takeover_wake.notify_one();
    }
    let phase = phase(&job);
    let failure = job.failure.as_ref().filter(|_| phase == "failed");
    Ok(
        json!({"takeover":phase,"index":failure.and_then(|v| v.index),
        "code":failure.map(|v| &v.code),"detail":failure.and_then(|v| v.detail.as_ref())}),
    )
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
    Ok(json!({"outcome":"aborted","reservationDropped":true}))
}

pub(crate) fn accept(store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    let lifted = store.accept_hub_takeover(id).map_err(call_error)?;
    Ok(json!({"lifted":lifted.iter().map(crate::hex16).collect::<Vec<_>>()}))
}

pub(crate) fn release(state: &EngramState, store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    let outcome = match store.release_hub_takeover(id).map_err(call_error)? {
        ReleasedCutOutcome::Published => {
            state.hub_cuts.delete_wake.notify_one();
            "published"
        }
        ReleasedCutOutcome::Aborted => "aborted",
    };
    Ok(json!({"outcome":outcome,"reservationDropped":true}))
}

fn readable(job: &HubTakeover) -> bool {
    matches!(
        job.phase,
        HubTakeoverPhase::Importing | HubTakeoverPhase::Taken | HubTakeoverPhase::Accepted
    )
}

pub(crate) fn manifest(job: HubTakeover) -> DoorResult<CutBody> {
    if !readable(&job) || !job.manifest_verified {
        return Err(json!({"error":"cut_not_published"}));
    }
    Ok(CutBody {
        author: job.request.author,
        items: job.items,
    })
}

pub(crate) fn read(
    store: &EngramStore,
    job: &HubTakeover,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> DoorResult<Value> {
    if !readable(job) {
        return Err(json!({"error":"cut_not_published"}));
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

    fn defer(context: &str, error: impl std::fmt::Display) -> Self {
        eprintln!("hub takeover {context}: {error}");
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

async fn receive_manifest(
    store: &EngramStore,
    hub: &dyn HubObjects,
    identity: &CutIdentity,
    key: &[u8; 32],
    hash: &[u8; 32],
    cancel: &CancellationToken,
) -> Result<(Manifest, ChunkToken)> {
    let name = format!("{}/manifest", crate::hex16(&identity.cut_id));
    let mut download = spool::Download::new(cancellable(cancel, hub.get(&name)).await??)?;
    let mut opener = FrameOpener::new(key, &identity.cut_id, ObjectIndex::Manifest);
    let mut bytes = Vec::new();
    while let Some((wire, last)) = cancellable(cancel, download.next()).await?? {
        live(store, identity.cut_id)?;
        bytes.extend(opener.open_frame(&wire, last)?);
    }
    opener.finish()?;
    Ok((Manifest::decode(&bytes, identity, hash)?, download.token()))
}

async fn verify_manifest(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
    manifest: Arc<Manifest>,
    token: ChunkToken,
) -> Result<()> {
    let sessions: BTreeSet<_> = manifest.items.iter().map(|i| i.session_ref).collect();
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
        let items: Vec<_> = manifest.items.iter().map(import_item).collect();
        match store.install_hub_manifest(id, &items, token.as_str())? {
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
}

async fn import_stream(
    store: &EngramStore,
    hub: &dyn HubObjects,
    job: &HubTakeover,
    manifest: Arc<Manifest>,
    index: usize,
    key: &zeroize::Zeroizing<[u8; 32]>,
    context: &ImportContext<'_, impl Fn(&Path) -> std::io::Result<u64>>,
) -> Result<()> {
    let cancel = &context.guard.cancel;
    let item = &manifest.items[index];
    let name = format!("{}/{index}", crate::hex16(&job.id));
    let mut download = spool::Download::new(cancellable(cancel, hub.get(&name)).await??)?;
    live(store, job.id)?;
    download.check_stream_length(item.plain_length)?;
    let (spool, mut file) =
        spool::Spool::create(context.root, job.id, download.size(), &context.free_space)?;
    let mut opener = FrameOpener::new(key, &job.id, ObjectIndex::Stream(index));
    let mut running = item.running_at_floor()?;
    while let Some((wire, last)) = cancellable(cancel, download.next()).await?? {
        live(store, job.id)?;
        running.update(&opener.open_frame(&wire, last)?);
        spool::write_frame(&mut file, &wire).await?;
    }
    opener.finish()?;
    if running.len() != item.end_offset || running.finish() != item.digest {
        return Err(Stop::code("verify_failed"));
    }
    spool::finish(file).await?;

    let store = store.clone();
    let id = job.id;
    let key = key.clone();
    let token = download.token();
    let size = download.size();
    let retries = Arc::clone(&context.guard.active.retries);
    tokio::task::spawn_blocking(move || {
        let item = &manifest.items[index];
        let imported = store.import_hub_takeover_stream_with_progress(
            id,
            &import_item(item),
            token.as_str(),
            crate::session::writer::MAX_RECORD_BYTES,
            || spool.reader(&key, id, index, size),
            || retries.lock().unwrap().progress(id, index),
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

async fn takeover(
    state: &EngramState,
    store: &EngramStore,
    access: &impl TakeoverAccess,
    job: &HubTakeover,
    context: &ImportContext<'_, impl Fn(&Path) -> std::io::Result<u64>>,
) -> Result<()> {
    live(store, job.id)?;
    let cancel = &context.guard.cancel;
    let connect = || async { Ok(cancellable(cancel, access.objects()).await??) };
    let active = context.guard.active;
    let mut hub = None;
    let prepared = match active.take_manifest(job.id) {
        Some(prepared) => prepared,
        None => {
            let identity = CutIdentity {
                cut_id: job.id,
                author_box: job.request.author,
                receiver_box: job.receiver,
            };
            let sealed = SealedKey::from_hex(&crate::hex_bytes(&job.request.sealed_key))
                .ok_or_else(|| Stop::code("verify_failed"))?;
            let key = cancellable(cancel, access.open_key(&sealed, &identity)).await??;
            let objects = retry_hub(store, job.id, cancel, connect).await?;
            hub = Some(objects);
            let (manifest, token) = retry_hub(store, job.id, cancel, || {
                receive_manifest(
                    store,
                    objects,
                    &identity,
                    &key,
                    &job.request.manifest_sha256,
                    cancel,
                )
            })
            .await?;
            PreparedManifest {
                key,
                manifest: Arc::new(manifest),
                token,
            }
        }
    };
    let result = verify_manifest(
        state,
        store,
        job.id,
        Arc::clone(&prepared.manifest),
        prepared.token.clone(),
    )
    .await;
    if matches!(result, Err(Stop::Deferred)) {
        active.defer_manifest(job.id, cancel, prepared);
        return result;
    }
    result?;
    let PreparedManifest { manifest, key, .. } = prepared;
    for index in 0..manifest.items.len() {
        if job.imported.get(index) == Some(&true)
            || !active.retries.lock().unwrap().due(job.id, index)
        {
            continue;
        }
        let objects = match hub {
            Some(objects) => objects,
            None => {
                let objects = retry_hub(store, job.id, cancel, connect).await?;
                hub = Some(objects);
                objects
            }
        };
        let result = retry_hub(store, job.id, cancel, || {
            import_stream(
                store,
                objects,
                job,
                Arc::clone(&manifest),
                index,
                &key,
                context,
            )
        })
        .await;
        match result {
            Err(Stop::Deferred) => context.guard.defer_stream(job.id, index)?,
            result => result.map_err(|stop| stop.at(index))?,
        }
    }
    Ok(())
}

pub(super) async fn tick(
    state: &EngramState,
    store: &EngramStore,
    access: &impl TakeoverAccess,
    spool_root: &Path,
    free_space: impl Fn(&Path) -> std::io::Result<u64>,
) -> std::result::Result<(), EngramStoreError> {
    let active = &state.hub_cuts.importing;
    for id in store.running_hub_takeovers()? {
        let importing = active.start(id);
        let Some(job) = store.hub_takeover(id)? else {
            continue;
        };
        if job.manifest_verified && !active.retries.lock().unwrap().has_due(&job) {
            continue;
        }
        let context = ImportContext {
            root: spool_root,
            free_space: &free_space,
            guard: &importing,
        };
        match takeover(state, store, access, &job, &context).await {
            Err(Stop::Failure(failure)) => {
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
            _ => {}
        }
    }
    Ok(())
}

pub(super) async fn run(state: &EngramState, store: &EngramStore, data_dir: &Path) {
    let spool_root = data_dir.join("hub-import");
    // No spool survives a process restart: a partial download must be fetched
    // again, and completed or abandoned jobs have no use for their ciphertext.
    spool::sweep(&spool_root);
    loop {
        let access = LiveHub {
            state,
            consumer: OnceCell::new(),
            objects: OnceCell::new(),
        };
        if let Err(error) = tick(state, store, &access, &spool_root, |path: &Path| {
            fs4::available_space(path)
        })
        .await
        {
            eprintln!("hub takeover driver: {error}");
        }
        tokio::select! {
            () = state.hub_cuts.takeover_wake.notified() => {},
            () = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
}

#[cfg(test)]
mod tests;
