use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use engram_core::archive_file::{
    ArchiveReader, OpenError, OpenKey, OpenedArchive, Protection, StreamObject,
};
use engram_store::archives::ArchiveRestoreLink;
use zeroize::Zeroizing;

use super::{
    call_error, check_staged_space, door_store, finish_parts, import_item, live, pending_streams,
    spool, start_reply, stream_result, verify_manifest, Arc, DoorResult, EngramState, EngramStore,
    HubTakeover, ImportContext, ImportIds, ManifestItem, Result, Stop, Value, FRAME_WIRE_LEN,
};
use crate::{
    archive::{
        cleanup::Paths,
        cloud_backup_account, open_with_current_keys, open_with_earlier_keys,
        tickets::{self, Purpose, Refusal, TicketKey},
    },
    keystore::{earlier_keys::EarlierKeys, Keystore, KeystoreError, KeystoreFile},
    session_door::invalid_field,
};
use engram_core::wire_hex;
use serde_json::json;
#[cfg(test)]
use {super::SPOOL_FOLDER, std::fs};

type Id = [u8; 16];

struct Refused(Value);

impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        Self(match refusal {
            Refusal::Unreadable(reason) => {
                json!({"error":refusal.code(),"reason":reason})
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
    let copy = file.try_clone().map_err(|_| unavailable())?;
    let reader = ArchiveReader::read_header(copy, Some(archive_id)).map_err(opened_error)?;

    let admit_opened = |mut opened: OpenedArchive<File>| {
        opened.length_walk().map_err(opened_error)?;
        let items: Vec<_> = opened.manifest().items.iter().map(import_item).collect();
        let (database, needed) = store.archive_restore_space(&items).map_err(call_error)?;
        spool::check_free_space(
            &database,
            needed.saturating_add(spool::DISK_MARGIN),
            free_space,
        )
        .map_err(|error| match error {
            Stop::Failure(failure) if failure.code == "receiver_disk_full" => {
                json!({"error":"receiver_disk_full"})
            }
            _ => unavailable(),
        })?;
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
            let local_account = cloud_backup_account(state).map_err(|_| unavailable())?;
            if local_account.is_some() && ticket.is_some() {
                return Err(invalid_field("archive.ticket"));
            }
            let opened = match local_account {
                None => Err(OpenError::ProtectionUnavailable),
                Some(account) if account != account_id => Err(OpenError::Account),
                Some(_) => {
                    let enrollment = state.enrollment_checked().map_err(|_| unavailable())?;
                    open_with_current_keys(reader, enrollment.as_ref())
                }
            };
            let opened = match opened {
                Ok(opened) => opened,
                Err(refused) => {
                    let keystore = state.keystore.as_ref().ok_or_else(unavailable)?;
                    let earlier = keystore.earlier_keys().map_err(|_| unavailable())?;
                    let opened = open_with_earlier_keys(&file, archive_id, &earlier)
                        .map_err(|_| unavailable())?
                        .ok_or_else(|| opened_error(refused))?;
                    if ticket.is_some() {
                        return Err(invalid_field("archive.ticket"));
                    }
                    opened
                }
            };
            admit_opened(opened)?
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

fn reply(state: &EngramState, job: &HubTakeover, link: &ArchiveRestoreLink) -> DoorResult<Value> {
    let participants: Value =
        serde_json::from_str(&link.participants_json).map_err(|_| unavailable())?;
    let mut reply = start_reply(state, job);
    reply["agentId"] = json!(link.agent_id);
    reply["participants"] = participants;
    Ok(reply)
}

/// Not a stream: the place in a restore's delays for the account's keys, which
/// every stream needs.
const KEYS: usize = usize::MAX;

/// The backup keys that can open an archive: the ones of the setup here, and
/// those of earlier setups if these don't.
type AccountKeys = (Option<Keystore>, Vec<EarlierKeys>);

enum Credentials {
    Account(Box<AccountKeys>),
    Password(Arc<TicketKey>),
}

fn account_keys(
    keystore: &KeystoreFile,
    file: File,
    archive_id: Id,
) -> std::result::Result<AccountKeys, KeystoreError> {
    let current = keystore.load()?;
    if current.is_none() {
        // The setup here is just being replaced, and its keys are on the way to
        // their new place.
        keystore.require_no_replacement().map_err(|_| {
            KeystoreError::KeysUnavailable("a new setup is taking the place of the old one".into())
        })?;
    }
    let opens = ArchiveReader::read_header(file, Some(archive_id))
        .ok()
        .is_some_and(|reader| open_with_current_keys(reader, current.as_ref()).is_ok());
    let earlier = if opens {
        Vec::new()
    } else {
        keystore.earlier_keys()?
    };
    Ok((current, earlier))
}

fn open_account(
    file: &File,
    archive_id: Id,
    (current, earlier): &AccountKeys,
) -> std::result::Result<OpenedArchive<File>, Stop> {
    if !earlier.is_empty() {
        return open_with_earlier_keys(file, archive_id, earlier)
            .map_err(|error| Stop::defer("archive file", error))?
            .ok_or_else(|| Stop::code("verify_failed"));
    }
    let copy = file
        .try_clone()
        .map_err(|error| Stop::defer("archive file", error))?;
    let reader = ArchiveReader::read_header(copy, Some(archive_id)).map_err(verify_failed)?;
    open_with_current_keys(reader, current.as_ref()).map_err(verify_failed)
}

fn verify_failed<T>(_: T) -> Stop {
    Stop::code("verify_failed")
}

fn open_restore_file(path: &Path) -> Result<File> {
    File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Stop::code("verify_failed")
        } else {
            Stop::defer("archive file", error)
        }
    })
}

/// Import one stream straight from its region of the archive file. A local
/// archive needs no spool copy: the importer's first pass authenticates the
/// frames and the stream digest before its second pass reads the same region
/// again to write records.
async fn import_archive_stream(
    store: &EngramStore,
    file: &File,
    object: StreamObject,
    ids: ImportIds,
    item: ManifestItem,
    key: &Zeroizing<[u8; 32]>,
    context: &ImportContext<'_, impl Fn(&Path) -> io::Result<u64>>,
) -> Result<()> {
    let ImportIds { job_id, frame_id } = ids;
    let index = item.index;
    live(store, job_id)?;
    let StreamObject {
        offset,
        wire_length,
    } = object;
    spool::check_wire_length(
        wire_length,
        wire_length.div_ceil(FRAME_WIRE_LEN as u64),
        item.plain_length,
    )?;
    if !context.staged {
        spool::check_free_space(
            context.root,
            spool::archive_disk_needed(wire_length),
            &context.free_space,
        )?;
        store.clear_takeover_disk_failure(job_id)?;
    }
    let file = file
        .try_clone()
        .map_err(|error| Stop::defer("archive file", error))?;
    let store = store.clone();
    let key = key.clone();
    let retries = Arc::clone(&context.guard.active.retries);
    tokio::task::spawn_blocking(move || {
        // The importer opens the region twice, one pass after the other, so
        // the shared file position of the cloned handle is never contended.
        let open = || {
            let mut region = file.try_clone()?;
            region.seek(SeekFrom::Start(offset))?;
            Ok(spool::Reader::new(
                region.take(wire_length),
                &key,
                frame_id,
                index,
                wire_length,
            ))
        };
        let imported = store.import_hub_takeover_stream_with_progress(
            job_id,
            &import_item(&item),
            None,
            crate::session::writer::MAX_RECORD_BYTES,
            open,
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

pub(super) async fn import(
    state: &EngramState,
    store: &EngramStore,
    job: &HubTakeover,
    link: &ArchiveRestoreLink,
    context: &ImportContext<'_, impl Fn(&Path) -> io::Result<u64>>,
) -> Result<()> {
    live(store, job.id)?;
    let keystore = state
        .keystore
        .as_ref()
        .ok_or_else(|| Stop::code("verify_failed"))?
        .clone();
    let credentials = match link.ticket_fingerprint {
        Some(fingerprint) => Credentials::Password(
            state
                .archive_tickets
                .bound_key(fingerprint, job.id)
                .map_err(|error| Stop::code(error.code()))?,
        ),
        None => {
            let retries = &context.guard.active.retries;
            if !retries.lock().unwrap().due(job.id, KEYS) {
                return Ok(());
            }
            let loading = keystore.clone();
            let archive_id = link.archive_id;
            match tokio::task::spawn_blocking(move || {
                let path = Paths::new(&loading.data_dir(), archive_id).published;
                let file = open_restore_file(&path)?;
                Ok::<_, Stop>(account_keys(&loading, file, archive_id))
            })
            .await
            .map_err(|error| Stop::defer("archive key task", error))??
            {
                Ok(keys) => {
                    retries.lock().unwrap().progress(job.id, KEYS);
                    Credentials::Account(Box::new(keys))
                }
                Err(error) if crate::state::keys_can_load_later(&error) => {
                    let (_, detail) = crate::enrollment_load_failure(error);
                    tracing::warn!(
                        detail = %detail,
                        "restoring an archive waits for the backup keys"
                    );
                    return context.guard.defer_stream(job.id, KEYS);
                }
                Err(_) => return Err(Stop::code("verify_failed")),
            }
        }
    };
    let ids = ImportIds {
        job_id: job.id,
        frame_id: link.archive_id,
    };
    let path = Paths::new(&keystore.data_dir(), ids.frame_id).published;
    let manifest_sha256 = job.request.manifest_sha256;
    let (file, layout, key, items) = tokio::task::spawn_blocking(move || {
        let file = open_restore_file(&path)?;
        let mut opened = match &credentials {
            Credentials::Account(keys) => open_account(&file, ids.frame_id, keys)?,
            Credentials::Password(key) => {
                let copy = file
                    .try_clone()
                    .map_err(|error| Stop::defer("archive file", error))?;
                ArchiveReader::read_header(copy, Some(ids.frame_id))
                    .and_then(|reader| reader.open(OpenKey::PasswordKey(&key.wrap_key)))
                    .map_err(verify_failed)?
            }
        };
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
    let staged = check_staged_space(store, job.id, &items, context, false)?;
    let context = ImportContext {
        staged,
        root: context.root,
        free_space: &context.free_space,
        guard: context.guard,
    };
    for index in pending_streams(job, context.guard, items.len()) {
        live(store, job.id)?;
        if staged {
            check_staged_space(store, job.id, &items, &context, false)?;
        }
        let result = match layout.get(index) {
            Some(&object) => {
                import_archive_stream(
                    store,
                    &file,
                    object,
                    ids,
                    items[index].clone(),
                    &key,
                    &context,
                )
                .await
            }
            None => Err(Stop::code("verify_failed")),
        };
        stream_result(job.id, context.guard, index, result)?;
    }
    finish_parts(store, job.id).await
}

#[cfg(test)]
#[path = "restore/tests.rs"]
mod tests;
