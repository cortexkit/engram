use std::{path::Path, sync::Arc};

use engram_core::hub_cut::{FrameOpener, SealedKey};
use engram_store::{
    EngramStoreError, HubImportItem, HubManifestInstall, HubTakeover, HubTakeoverFailure,
    HubTakeoverPhase, HubTakeoverRequest,
};

use super::*;
use crate::agent_sync::invalid_field;

mod spool;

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
    if phase(&job) == "in_progress" {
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
                tokio::time::sleep(Duration::from_secs(seconds)).await;
            }
            result => return result,
        }
    }
}

async fn receive_manifest(
    store: &EngramStore,
    hub: &dyn HubObjects,
    identity: &CutIdentity,
    key: &[u8; 32],
    hash: &[u8; 32],
) -> Result<(Manifest, ChunkToken)> {
    let name = format!("{}/manifest", crate::hex16(&identity.cut_id));
    let mut download = spool::Download::new(hub.get(&name).await?)?;
    let mut opener = FrameOpener::new(key, &identity.cut_id, ObjectIndex::Manifest);
    let mut bytes = Vec::new();
    while let Some((wire, last)) = download.next().await? {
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

struct Disk<'a, F> {
    root: &'a Path,
    free_space: F,
}

async fn import_stream(
    store: &EngramStore,
    hub: &dyn HubObjects,
    job: &HubTakeover,
    manifest: Arc<Manifest>,
    index: usize,
    key: &zeroize::Zeroizing<[u8; 32]>,
    disk: &Disk<'_, impl Fn(&Path) -> std::io::Result<u64>>,
) -> Result<()> {
    let item = &manifest.items[index];
    let name = format!("{}/{index}", crate::hex16(&job.id));
    let mut download = spool::Download::new(hub.get(&name).await?)?;
    live(store, job.id)?;
    download.check_stream_length(item.plain_length)?;
    let (spool, mut file) =
        spool::Spool::create(disk.root, job.id, download.size(), &disk.free_space)?;
    let mut opener = FrameOpener::new(key, &job.id, ObjectIndex::Stream(index));
    let mut running = item.running_at_floor()?;
    while let Some((wire, last)) = download.next().await? {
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
    tokio::task::spawn_blocking(move || {
        let item = &manifest.items[index];
        let imported = store.import_hub_takeover_stream(
            id,
            &import_item(item),
            token.as_str(),
            crate::session::writer::MAX_RECORD_BYTES,
            || spool.reader(&key, id, index, size),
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
    spool_root: &Path,
    free_space: impl Fn(&Path) -> std::io::Result<u64>,
) -> Result<()> {
    live(store, job.id)?;
    let identity = CutIdentity {
        cut_id: job.id,
        author_box: job.request.author,
        receiver_box: job.receiver,
    };
    let sealed = SealedKey::from_hex(&crate::hex_bytes(&job.request.sealed_key))
        .ok_or_else(|| Stop::code("verify_failed"))?;
    let key = access.open_key(&sealed, &identity).await?;
    let hub = retry_hub(store, job.id, || async move { Ok(access.objects().await?) }).await?;
    let (manifest, token) = retry_hub(store, job.id, || {
        receive_manifest(store, hub, &identity, &key, &job.request.manifest_sha256)
    })
    .await?;
    let manifest = Arc::new(manifest);
    verify_manifest(state, store, job.id, Arc::clone(&manifest), token).await?;
    let disk = Disk {
        root: spool_root,
        free_space,
    };
    for index in 0..manifest.items.len() {
        if job.imported.get(index) == Some(&true) {
            continue;
        }
        retry_hub(store, job.id, || {
            import_stream(store, hub, job, Arc::clone(&manifest), index, &key, &disk)
        })
        .await
        .map_err(|stop| stop.at(index))?;
    }
    Ok(())
}

async fn tick(
    state: &EngramState,
    store: &EngramStore,
    access: &impl TakeoverAccess,
    spool_root: &Path,
    free_space: impl Fn(&Path) -> std::io::Result<u64>,
) -> std::result::Result<(), EngramStoreError> {
    for id in store.running_hub_takeovers()? {
        let Some(job) = store.hub_takeover(id)? else {
            continue;
        };
        if let Err(Stop::Failure(failure)) =
            takeover(state, store, access, &job, spool_root, &free_space).await
        {
            store.fail_hub_takeover(id, &failure)?;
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
