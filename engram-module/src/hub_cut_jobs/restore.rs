use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use engram_core::archive_file::{
    AccountKey, ArchiveReader, OpenError, OpenKey, OpenedArchive, Protection, StreamObject,
};
use engram_store::archives::ArchiveRestoreLink;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use zeroize::Zeroizing;

use super::{
    call_error, door_store, import_stream, live, pending_streams, spool, start_reply,
    stream_result, verify_manifest, Arc, DoorResult, EngramState, EngramStore, HubError,
    HubTakeover, ImportContext, ImportIds, ImportObjectSource, ManifestItem, ObjectIndex, Result,
    Stop, Value, FRAME_WIRE_LEN, SPOOL_FOLDER,
};
use crate::{
    archive::{
        cleanup::Paths,
        cloud_backup_account,
        tickets::{self, Purpose, Refusal, TicketKey},
    },
    hub_objects::ImportObject,
    keystore::Keystore,
    session_door::invalid_field,
};
use engram_core::wire_hex;
use serde_json::json;

type Id = [u8; 16];

struct Refused(Value);

impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        Self(match refusal {
            Refusal::Unreadable(reason) => {
                json!({"error":refusal.code(),"detail":{"reason":reason}})
            }
            _ => json!({"error":refusal.code()}),
        })
    }
}

fn unavailable() -> Value {
    json!({"error":"unavailable"})
}

fn opened_error(error: OpenError) -> Value {
    Refused::from(Refusal::from(error)).0
}

pub(crate) fn start(
    state: &EngramState,
    store: &EngramStore,
    id: Id,
    params: &Value,
) -> DoorResult<Value> {
    admit(state, store, id, params, |path| fs4::available_space(path))
}

fn admit(
    state: &EngramState,
    store: &EngramStore,
    id: Id,
    params: &Value,
    free_space: impl FnOnce(&Path) -> io::Result<u64>,
) -> DoorResult<Value> {
    for field in ["author", "manifestSha256", "sealedKey"] {
        if params.get(field).is_some() {
            return Err(invalid_field(field));
        }
    }
    let archive = params["archive"]
        .as_object()
        .filter(|fields| {
            fields
                .keys()
                .all(|key| matches!(key.as_str(), "archiveId" | "ticket"))
        })
        .ok_or_else(|| invalid_field("archive"))?;
    let archive_id = archive
        .get("archiveId")
        .and_then(Value::as_str)
        .and_then(wire_hex::decode)
        .ok_or_else(|| invalid_field("archive.archiveId"))?;
    let ticket = archive.get("ticket").map(|value| {
        value
            .as_str()
            .ok_or(Refusal::Unknown)
            .and_then(tickets::fingerprint)
    });

    // Keep the published file stable against deletion or replacement through
    // the transaction that registers this cut as using it.
    let lock = state.hub_cuts.archive_locks.for_id(archive_id);
    let _guard = lock.lock().unwrap();
    let fingerprint = match ticket {
        Some(Err(_)) => {
            if store.session_cut_kind(id).map_err(door_store)?.is_some() {
                return Err(Refused::from(Refusal::IdReused).0);
            }
            None
        }
        _ => {
            let fingerprint = ticket.and_then(std::result::Result::ok);
            if let Some((job, link)) = store
                .replay_archive_restore(id, archive_id, fingerprint)
                .map_err(call_error)?
            {
                return reply(state, &job, &link);
            }
            fingerprint
        }
    };

    if !store
        .archive_available_for_restore(archive_id)
        .map_err(door_store)?
    {
        return Err(Refused::from(Refusal::NotFound).0);
    }
    let data_dir = state.keystore.as_ref().ok_or_else(unavailable)?.data_dir();
    let path = Paths::new(&data_dir, archive_id).published;
    let file = File::open(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Refused::from(Refusal::NotFound).0,
        _ => unavailable(),
    })?;
    let reader = ArchiveReader::read_header(file, Some(archive_id)).map_err(opened_error)?;

    let admit_opened = |mut opened: OpenedArchive<File>| {
        let largest_stream = opened
            .length_walk()
            .map_err(opened_error)?
            .iter()
            .map(|object| object.wire_length)
            .max()
            .unwrap_or(0);
        check_disk(&data_dir, largest_stream, free_space)?;
        let label = &opened.manifest().label;
        let link = ArchiveRestoreLink {
            archive_id: opened.header().archive_id,
            ticket_fingerprint: fingerprint,
            agent_id: label.agent_id.clone(),
            participants_json: serde_json::to_string(&label.participants)
                .map_err(|_| unavailable())?,
        };
        // A restore has no hub recipient; the receiver field is never used to open it.
        store
            .start_archive_restore(id, [0; 16], &link, opened.manifest_sha256())
            .map_err(call_error)
    };
    let (job, link) = match reader.header().protection {
        Protection::AccountKeys { account_id, .. } => {
            let local_account = cloud_backup_account(state)
                .map_err(|_| unavailable())?
                .ok_or_else(|| Refused::from(Refusal::ProtectionUnavailable).0)?;
            if ticket.is_some() {
                return Err(invalid_field("archive.ticket"));
            }
            if local_account != account_id {
                return Err(opened_error(OpenError::Account));
            }
            let enrollment = state.enrollment_checked().map_err(|_| unavailable())?;
            admit_opened(open_account(reader, enrollment.as_ref()).map_err(opened_error)?)?
        }
        Protection::Password(_) => {
            let fingerprint = fingerprint.ok_or_else(|| Refused::from(Refusal::Unknown).0)?;
            state
                .archive_tickets
                .admit(fingerprint, Purpose::Restore(archive_id), id, |key| {
                    let opened = reader
                        .open(OpenKey::PasswordKey(&key.wrap_key))
                        .map_err(|error| Refused(opened_error(error)))?;
                    admit_opened(opened).map_err(Refused)
                })
                .map_err(|refused| refused.0)?
        }
    };
    reply(state, &job, &link)
}

fn check_disk(
    data_dir: &Path,
    largest_stream: u64,
    free_space: impl FnOnce(&Path) -> io::Result<u64>,
) -> DoorResult<()> {
    let spool_root = data_dir.join(SPOOL_FOLDER);
    // The spool directory may not exist yet. Its parent is on the filesystem
    // where it would be created; admission never needs to create it.
    let path = match fs::symlink_metadata(&spool_root) {
        Ok(metadata) if metadata.is_dir() && !engram_core::native_paths::is_link(&metadata) => {
            &spool_root
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => data_dir,
        _ => return Err(unavailable()),
    };
    let free = free_space(path).map_err(|_| unavailable())?;
    if free < spool::disk_needed(largest_stream) {
        return Err(json!({"error":"receiver_disk_full"}));
    }
    Ok(())
}

fn reply(state: &EngramState, job: &HubTakeover, link: &ArchiveRestoreLink) -> DoorResult<Value> {
    let participants: Value =
        serde_json::from_str(&link.participants_json).map_err(|_| unavailable())?;
    let mut reply = start_reply(state, job);
    reply["agentId"] = json!(link.agent_id);
    reply["participants"] = participants;
    Ok(reply)
}

fn open_account<R: Read + Seek>(
    reader: ArchiveReader<R>,
    enrollment: Option<&Keystore>,
) -> std::result::Result<OpenedArchive<R>, OpenError> {
    let Protection::AccountKeys { account_id, epoch } = reader.header().protection else {
        return Err(OpenError::Damaged);
    };
    let enrollment = enrollment
        .filter(|keys| keys.is_cloud_enrollment())
        .ok_or(OpenError::ProtectionUnavailable)?;
    let key = enrollment
        .bmk_ref_for_epoch(epoch)
        .map(|master_key| AccountKey {
            account_id: enrollment.account_id,
            epoch,
            master_key,
        })
        .filter(|key| key.account_id == account_id);
    reader.open(OpenKey::AccountKeys(key))
}

enum Credentials {
    Account,
    Password(Arc<TicketKey>),
}

fn verify_failed<T>(_: T) -> Stop {
    Stop::code("verify_failed")
}

struct ArchiveSource {
    file: Arc<tokio::sync::Mutex<tokio::fs::File>>,
    layout: Vec<StreamObject>,
}

#[async_trait::async_trait]
impl ImportObjectSource for ArchiveSource {
    async fn get(&self, index: ObjectIndex) -> std::result::Result<ImportObject, HubError> {
        let ObjectIndex::Stream(index) = index else {
            return Err(HubError::VerifyFailed);
        };
        let StreamObject {
            offset,
            wire_length,
        } = *self.layout.get(index).ok_or(HubError::VerifyFailed)?;
        let mut file = Arc::clone(&self.file).lock_owned().await;
        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(|_| HubError::VerifyFailed)?;
        let chunks = futures_util::stream::try_unfold(
            (file, wire_length),
            |(mut file, remaining)| async move {
                if remaining == 0 {
                    return Ok(None);
                }
                let size = remaining.min(FRAME_WIRE_LEN as u64);
                let mut frame = vec![0; size as usize];
                file.read_exact(&mut frame)
                    .await
                    .map_err(|_| HubError::VerifyFailed)?;
                Ok(Some((frame, (file, remaining - size))))
            },
        );
        Ok(ImportObject {
            wire_len: wire_length,
            frame_count: wire_length.div_ceil(FRAME_WIRE_LEN as u64),
            token: None,
            chunks: Box::pin(chunks),
        })
    }
}

pub(super) async fn import(
    state: &EngramState,
    store: &EngramStore,
    job: &HubTakeover,
    link: &ArchiveRestoreLink,
    context: &ImportContext<'_, impl Fn(&Path) -> io::Result<u64>>,
) -> Result<()> {
    live(store, job.id)?;
    let credentials = match link.ticket_fingerprint {
        Some(fingerprint) => Credentials::Password(
            state
                .archive_tickets
                .bound_key(fingerprint, job.id)
                .map_err(|error| Stop::code(error.code()))?,
        ),
        None => Credentials::Account,
    };
    let keystore = state
        .keystore
        .as_ref()
        .ok_or_else(|| Stop::code("verify_failed"))?
        .clone();
    let ids = ImportIds {
        job_id: job.id,
        frame_id: link.archive_id,
    };
    let path = Paths::new(&keystore.data_dir(), ids.frame_id).published;
    let manifest_sha256 = job.request.manifest_sha256;
    let (file, layout, key, items) = tokio::task::spawn_blocking(move || {
        let mut file = File::open(path).map_err(verify_failed)?;
        let reader =
            ArchiveReader::read_header(&mut file, Some(ids.frame_id)).map_err(verify_failed)?;
        let mut opened = match &credentials {
            Credentials::Account => {
                let keys = keystore.load().map_err(verify_failed)?;
                open_account(reader, keys.as_ref())
            }
            Credentials::Password(key) => reader.open(OpenKey::PasswordKey(&key.wrap_key)),
        }
        .map_err(verify_failed)?;
        if opened.manifest_sha256() != manifest_sha256 {
            return Err(Stop::code("verify_failed"));
        }
        let layout = opened.length_walk().map_err(verify_failed)?.to_vec();
        let key = Zeroizing::new(*opened.content_key());
        let items: Arc<[ManifestItem]> = opened.manifest().items.clone().into();
        Ok((file, layout, key, items))
    })
    .await
    .map_err(|error| Stop::defer("archive open task", error))??;

    verify_manifest(state, store, job.id, Arc::clone(&items), None).await?;
    let source = ArchiveSource {
        file: Arc::new(tokio::sync::Mutex::new(tokio::fs::File::from_std(file))),
        layout,
    };
    for index in pending_streams(job, context.guard, items.len()) {
        live(store, job.id)?;
        let result = import_stream(
            store,
            &source,
            ids,
            Arc::clone(&items),
            index,
            &key,
            context,
        )
        .await;
        stream_result(job.id, context.guard, index, result)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "restore/tests.rs"]
mod tests;
