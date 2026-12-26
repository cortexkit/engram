use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use engram_core::archive_file::{ArchiveReader, Protection};
use engram_core::{durability::directory_barrier, private_fs, wire_hex};
use engram_store::archives::{ArchiveIdOwner, ArchiveRecord, ArchiveUpload, ArchiveUploadState};
use engram_store::{EngramStore, EngramStoreError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::cleanup::{self, CleanupError, Locks, Paths};
use crate::enrollment::chain::fill_random;
use crate::hub_cut_jobs::takeover::DISK_MARGIN;
use crate::session_door::ARCHIVE_MANAGEMENT_REFUSALS;
use crate::{hex16, EngramState};

pub(crate) const BEGIN_OP: &str = "archive.import_begin";
pub(crate) const APPEND_OP: &str = "archive.import_append";
pub(crate) const STATUS_OP: &str = "archive.import_status";
pub(crate) const COMMIT_OP: &str = "archive.import_commit";
const CHUNK_LIMIT: usize = 1024 * 1024;
const IDLE_SECONDS: u64 = 24 * 60 * 60;

type Id = [u8; 16];
type Refusal = (String, String);
type Result<T> = std::result::Result<T, Refusal>;

#[derive(Default)]
pub(crate) struct Uploads {
    begin: Mutex<()>,
    parts: Locks,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn imports(data_dir: &Path) -> PathBuf {
    data_dir.join("archives/.imports")
}

fn part(data_dir: &Path, id: Id) -> PathBuf {
    imports(data_dir).join(format!("{}.part", hex16(&id)))
}

fn idle_note(data_dir: &Path, id: Id) -> PathBuf {
    part(data_dir, id).with_extension("idle")
}

fn internal(error: impl ToString) -> Refusal {
    ("internal_error".into(), error.to_string())
}

fn invalid(reason: &str) -> Refusal {
    ("invalid_request".into(), reason.into())
}

pub(crate) fn is_refusal_reason(reason: &str) -> bool {
    matches!(
        reason,
        "too_large" | "past_size" | "gap" | "conflict" | "committed" | "incomplete" | "digest"
    )
}

fn documented(method: &str, code: &'static str) -> Refusal {
    let meaning = ARCHIVE_MANAGEMENT_REFUSALS
        .iter()
        .find(|r| r.code == code && r.methods.contains(&method))
        .expect("archive import refusal must be documented")
        .meaning;
    (code.into(), meaning.into())
}

fn io_refusal(method: &str, error: io::Error) -> Refusal {
    if matches!(method, BEGIN_OP | APPEND_OP) && error.kind() == io::ErrorKind::StorageFull {
        documented(method, "receiver_disk_full")
    } else {
        internal(error)
    }
}

fn progress_refusal(method: &str, error: EngramStoreError) -> Refusal {
    if error.is_sqlite_disk_full() {
        documented(method, "receiver_disk_full")
    } else {
        internal(error)
    }
}

fn storage(state: &EngramState) -> Result<(&EngramStore, PathBuf)> {
    let store = state
        .store
        .as_ref()
        .ok_or_else(|| internal("no archive store"))?;
    let keystore = state
        .keystore
        .as_ref()
        .ok_or_else(|| internal("no archive data home"))?;
    Ok((store, keystore.data_dir()))
}

fn upload_id(params: &Value) -> Result<Id> {
    params["uploadId"]
        .as_str()
        .and_then(wire_hex::decode)
        .ok_or_else(|| invalid("uploadId must be 32 lowercase hex characters"))
}

fn upload(store: &EngramStore, id: Id, method: &str) -> Result<ArchiveUpload> {
    store
        .archive_upload(id)
        .map_err(internal)?
        .ok_or_else(|| documented(method, "not_found"))
}

pub(crate) fn begin(state: &EngramState, params: &Value) -> Result<Value> {
    begin_with(state, params, |path| fs4::available_space(path))
}

fn begin_with(
    state: &EngramState,
    params: &Value,
    available_space: impl FnOnce(&Path) -> io::Result<u64>,
) -> Result<Value> {
    let key = params["callerKey"]
        .as_str()
        .ok_or_else(|| invalid("callerKey must be a string"))?;
    let size = params["size"]
        .as_u64()
        .ok_or_else(|| invalid("size must be a nonnegative integer"))?;
    let (store, data_dir) = storage(state)?;
    let locks = &state.hub_cuts.archive_uploads;
    // Until the key has an upload ID, serialize its lookup and insertion with
    // other begins. Existing uploads still use their own locks against expiry.
    let _begin = locks.begin.lock().unwrap();
    if let Some(previous) = store.archive_upload_for_key(key).map_err(internal)? {
        let lock = locks.parts.for_id(previous.upload_id);
        let _guard = lock.lock().unwrap();
        if let Some(current) = store.archive_upload(previous.upload_id).map_err(internal)? {
            if current.size != size {
                return Err(documented(BEGIN_OP, "id_reused"));
            }
            if current.state == ArchiveUploadState::Open {
                store
                    .advance_archive_upload(current, current.landed, now())
                    .map_err(|error| progress_refusal(BEGIN_OP, error))?;
            }
            return Ok(json!({"uploadId": hex16(&current.upload_id)}));
        }
    }
    let mut id = [0; 16];
    fill_random(&mut id)?;
    let lock = locks.parts.for_id(id);
    let _guard = lock.lock().unwrap();
    let dir = imports(&data_dir);
    let io_error = |error| io_refusal(BEGIN_OP, error);
    private_fs::create_dir_all(&dir).map_err(io_error)?;
    if size > i64::MAX as u64
        || available_space(&dir).map_err(io_error)? < size.saturating_add(DISK_MARGIN)
    {
        return Err(documented(BEGIN_OP, "receiver_disk_full"));
    }
    let path = part(&data_dir, id);
    let file = private_fs::open_options()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(io_error)?;
    let result = (|| {
        file.sync_all().map_err(io_error)?;
        // The row must never refer to a part whose directory entry was not durable.
        for folder in [&dir, &data_dir.join("archives"), &data_dir] {
            directory_barrier(folder).map_err(io_error)?;
        }
        store
            .start_archive_upload(id, key, size, now())
            .map_err(|error| progress_refusal(BEGIN_OP, error))
    })();
    drop(file);
    if result.is_err() && matches!(store.archive_upload(id), Ok(None)) {
        cleanup::unlink(&path).map_err(io_error)?;
    }
    result?;
    Ok(json!({"uploadId": hex16(&id)}))
}

pub(crate) fn status(state: &EngramState, params: &Value) -> Result<Value> {
    let id = upload_id(params)?;
    let (store, _) = storage(state)?;
    let lock = state.hub_cuts.archive_uploads.parts.for_id(id);
    let _guard = lock.lock().unwrap();
    let upload = upload(store, id, STATUS_OP)?;
    let state = match upload.state {
        ArchiveUploadState::Open => "open",
        ArchiveUploadState::Publishing { .. } => "publishing",
        ArchiveUploadState::Committed { .. } => "committed",
    };
    Ok(json!({"landed": upload.landed, "size": upload.size, "state": state}))
}

pub(crate) fn append(state: &EngramState, params: &Value) -> Result<Value> {
    append_with(state, params, |file, tail| {
        file.write_all(tail)?;
        file.sync_all()
    })
}

fn append_with(
    state: &EngramState,
    params: &Value,
    write_and_sync: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
) -> Result<Value> {
    let id = upload_id(params)?;
    let (store, data_dir) = storage(state)?;
    let lock = state.hub_cuts.archive_uploads.parts.for_id(id);
    let _guard = lock.lock().unwrap();
    let upload = upload(store, id, APPEND_OP)?;
    if upload.state != ArchiveUploadState::Open {
        return Err(invalid("committed"));
    }
    let offset = params["offset"]
        .as_u64()
        .ok_or_else(|| invalid("offset must be a nonnegative integer"))?;
    let text = params["bytes"]
        .as_str()
        .ok_or_else(|| invalid("bytes must be lowercase hex"))?;
    if text.len() > CHUNK_LIMIT * 2 {
        return Err(invalid("too_large"));
    }
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(invalid("bytes must be lowercase hex"));
    }
    let end = offset
        .checked_add(pairs.len() as u64)
        .filter(|&end| end <= upload.size)
        .ok_or_else(|| invalid("past_size"))?;
    if offset > upload.landed {
        return Err(invalid("gap"));
    }
    let bytes = pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(wire_hex::decode::<1>)
                .map(|[byte]| byte)
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| invalid("bytes must be lowercase hex"))?;

    let io_error = |error| io_refusal(APPEND_OP, error);
    let path = part(&data_dir, id);
    let mut file = private_fs::open_options()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io_error)?;
    let overlap = (upload.landed.min(end) - offset) as usize;
    if overlap != 0 {
        let mut existing = vec![0; overlap];
        file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
        file.read_exact(&mut existing).map_err(io_error)?;
        if existing != bytes[..overlap] {
            return Err(invalid("conflict"));
        }
    }
    if end > upload.landed {
        // Discard any tail left by an earlier failure before writing new bytes.
        truncate_part(&file, upload.landed).map_err(io_error)?;
        file.seek(SeekFrom::Start(upload.landed))
            .map_err(io_error)?;
        if let Err(error) = write_and_sync(&mut file, &bytes[overlap..]) {
            rollback_append(&file, upload.landed);
            return Err(io_error(error));
        }
    }
    let landed = upload.landed.max(end);
    if let Err(error) = store.advance_archive_upload(upload, landed, now()) {
        // Check the durable boundary before undoing a write whose journal
        // update failed; if the journal is unreadable, leave it for recovery.
        if landed > upload.landed
            && matches!(store.archive_upload(id), Ok(Some(current)) if current.landed == upload.landed)
        {
            rollback_append(&file, upload.landed);
        }
        return Err(progress_refusal(APPEND_OP, error));
    }
    Ok(json!({"landed": landed}))
}

fn truncate_part(file: &File, landed: u64) -> io::Result<()> {
    match file.metadata()?.len().cmp(&landed) {
        std::cmp::Ordering::Less => Err(io::Error::other("archive upload lost landed bytes")),
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Greater => {
            file.set_len(landed)?;
            file.sync_all()
        }
    }
}

fn rollback_append(file: &File, landed: u64) {
    if let Err(error) = truncate_part(file, landed) {
        tracing::warn!(error = %error, "could not undo a failed write while importing an archive");
    }
}

#[derive(Clone, Copy)]
enum PublishStep {
    Reserved,
    Linked,
}

pub(crate) fn commit(state: &EngramState, params: &Value) -> Result<Value> {
    commit_with(state, params, |_| {})
}

fn commit_with(
    state: &EngramState,
    params: &Value,
    mut checkpoint: impl FnMut(PublishStep),
) -> Result<Value> {
    let id = upload_id(params)?;
    let sha256 = params["sha256"]
        .as_str()
        .and_then(wire_hex::decode)
        .ok_or_else(|| invalid("sha256 must be 64 lowercase hex characters"))?;
    let (store, data_dir) = storage(state)?;
    let part = part(&data_dir, id);
    let lock = state.hub_cuts.archive_uploads.parts.for_id(id);
    let _guard = lock.lock().unwrap();
    let upload = upload(store, id, COMMIT_OP)?;
    let archive_id = match upload.state {
        ArchiveUploadState::Open => {
            if upload.landed != upload.size {
                return Err(invalid("incomplete"));
            }
            let file = matching_file(&part, upload.size, sha256)
                .map_err(internal)?
                .ok_or_else(|| invalid("digest"))?;
            let record = read_record(file, upload.size, sha256, None)
                .map_err(|_| ("archive_unreadable".into(), "damaged".into()))?;
            let archive_id = record.archive_id;
            let paths = Paths::new(&data_dir, archive_id);
            let final_lock = state.hub_cuts.archive_locks.for_id(archive_id);
            let _final_guard = final_lock.lock().unwrap();
            match store.archive_id_owner(archive_id).map_err(internal)? {
                None => {
                    store
                        .publish_archive_upload(id, archive_id, sha256)
                        .map_err(internal)?;
                    checkpoint(PublishStep::Reserved);
                    replace_with_link(&part, &paths).map_err(internal)?;
                    checkpoint(PublishStep::Linked);
                    store.finish_archive_upload(id, &record).map_err(internal)?;
                }
                Some(ArchiveIdOwner::Record) => {
                    let existing = store
                        .archive_record(archive_id)
                        .map_err(internal)?
                        .ok_or_else(|| internal("archive owner has no record"))?;
                    if existing.sha256 != sha256 || existing.size != upload.size {
                        return Err(documented(COMMIT_OP, "id_reused"));
                    }
                    if matching_file(&paths.published, existing.size, existing.sha256)
                        .map_err(internal)?
                        .is_none()
                    {
                        replace_with_link(&part, &paths).map_err(internal)?;
                    } else {
                        // A previous repair may have linked but not synced the directory.
                        directory_barrier(&paths.folder).map_err(internal)?;
                    }
                    store
                        .reuse_archive_record(id, &existing)
                        .map_err(internal)?;
                }
                Some(_) => return Err(documented(COMMIT_OP, "id_reused")),
            }
            archive_id
        }
        ArchiveUploadState::Publishing {
            archive_id,
            sha256: saved,
        } => {
            if sha256 != saved {
                return Err(invalid("digest"));
            }
            finish_publishing(state, store, &data_dir, upload, archive_id, saved, false)
                .map_err(internal)?;
            archive_id
        }
        ArchiveUploadState::Committed {
            archive_id,
            sha256: saved,
        } => {
            if sha256 != saved {
                return Err(invalid("digest"));
            }
            archive_id
        }
    };
    cleanup::unlink(&part).map_err(internal)?;
    cleanup::unlink(&idle_note(&data_dir, id)).map_err(internal)?;
    Ok(json!({"archiveId": hex16(&archive_id)}))
}

fn sized_file(path: &Path, size: u64) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file() && metadata.len() == size),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn matching_file(path: &Path, size: u64, sha256: [u8; 32]) -> io::Result<Option<File>> {
    if !sized_file(path, size)? {
        return Ok(None);
    }
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let count = io::copy(&mut file, &mut hash)?;
    if count != size || <[u8; 32]>::from(hash.finalize()) != sha256 {
        return Ok(None);
    }
    file.rewind()?;
    Ok(Some(file))
}

pub(super) fn read_record(
    file: File,
    size: u64,
    sha256: [u8; 32],
    expected_id: Option<Id>,
) -> io::Result<ArchiveRecord> {
    let reader = ArchiveReader::read_header(file, expected_id)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "damaged archive header"))?;
    let header = reader.header();
    if i64::try_from(header.created_at).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "archive creation time exceeds store range",
        ));
    }
    Ok(ArchiveRecord {
        archive_id: header.archive_id,
        size,
        sha256,
        created_at: header.created_at,
        protection: match header.protection {
            Protection::AccountKeys { .. } => "account_keys",
            Protection::Password(_) => "password",
        }
        .into(),
        spent: false,
    })
}

fn replace_with_link(part: &Path, paths: &Paths) -> io::Result<()> {
    match fs::hard_link(part, &paths.published) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // The archive ID lock excludes another owner while replacing a
            // stale file or repairing a damaged copy of an identical record.
            cleanup::unlink(&paths.published)?;
            fs::hard_link(part, &paths.published)?;
        }
        result => result?,
    }
    directory_barrier(&paths.folder)
}

fn finish_publishing(
    state: &EngramState,
    store: &EngramStore,
    data_dir: &Path,
    upload: ArchiveUpload,
    archive_id: Id,
    sha256: [u8; 32],
    recovering: bool,
) -> std::result::Result<(), CleanupError> {
    let lock = state.hub_cuts.archive_locks.for_id(archive_id);
    let _guard = lock.lock().unwrap();
    if store.archive_id_owner(archive_id)?
        != Some(ArchiveIdOwner::PublishingUpload {
            upload_id: upload.upload_id,
        })
    {
        return Err(io::Error::other("archive upload does not own its final file").into());
    }
    let paths = Paths::new(data_dir, archive_id);
    let record = if let Some(file) = matching_file(&paths.published, upload.size, sha256)? {
        let record = read_record(file, upload.size, sha256, Some(archive_id))?;
        // A crash can leave a visible but not yet durable link.
        directory_barrier(&paths.folder)?;
        record
    } else {
        let path = part(data_dir, upload.upload_id);
        let Some(file) = matching_file(&path, upload.size, sha256)? else {
            if recovering {
                store.retire_archive_upload(upload)?;
                return cleanup::unlink_unowned(store, archive_id, &paths.published);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "publishing upload lost its verified bytes",
            )
            .into());
        };
        let record = read_record(file, upload.size, sha256, Some(archive_id))?;
        replace_with_link(&path, &paths)?;
        record
    };
    Ok(store.finish_archive_upload(upload.upload_id, &record)?)
}

pub(crate) fn recover(
    state: &EngramState,
    store: &EngramStore,
    data_dir: &Path,
) -> std::result::Result<(), CleanupError> {
    for upload in store.archive_uploads()? {
        let path = part(data_dir, upload.upload_id);
        recover_upload(state, store, data_dir, upload, &path).map_err(CleanupError::at(&path))?;
    }

    // Begin makes the part durable before inserting the row; expiry removes
    // the row before unlinking the part. Reclaim parts stranded in either gap.
    let folder = imports(data_dir);
    let entries = match fs::read_dir(&folder) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result.map_err(|error| CleanupError::at(&folder)(error.into()))?,
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let file = name.to_str().and_then(|name| name.rsplit_once('.'));
        if let Some((id, kind)) =
            file.and_then(|(id, kind)| Some((wire_hex::decode::<16>(id)?, kind)))
        {
            if !matches!(kind, "part" | "idle" | "idle-writing") {
                continue;
            }
            if !entry.file_type()?.is_file() {
                continue;
            }
            let lock = state.hub_cuts.archive_uploads.parts.for_id(id);
            let _guard = lock.lock().unwrap();
            let upload = store.archive_upload(id)?;
            if kind == "idle-writing"
                || upload.is_none()
                || kind == "idle"
                    && upload.is_some_and(|upload| upload.state != ArchiveUploadState::Open)
            {
                let path = entry.path();
                cleanup::unlink(&path).map_err(|error| CleanupError::at(&path)(error.into()))?;
            }
        }
    }
    Ok(())
}

fn recover_upload(
    state: &EngramState,
    store: &EngramStore,
    data_dir: &Path,
    upload: ArchiveUpload,
    path: &Path,
) -> std::result::Result<(), CleanupError> {
    let lock = state
        .hub_cuts
        .archive_uploads
        .parts
        .for_id(upload.upload_id);
    let _guard = lock.lock().unwrap();
    match upload.state {
        ArchiveUploadState::Open => match private_fs::open_options().write(true).open(path) {
            Ok(file) if file.metadata()?.len() >= upload.landed => {
                truncate_part(&file, upload.landed)?;
            }
            Ok(_) => {
                store.retire_archive_upload(upload)?;
                cleanup::unlink(path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                store.retire_archive_upload(upload)?;
            }
            Err(error) => return Err(error.into()),
        },
        ArchiveUploadState::Publishing { archive_id, sha256 } => {
            finish_publishing(state, store, data_dir, upload, archive_id, sha256, true)?;
            cleanup::unlink(path)?;
        }
        ArchiveUploadState::Committed { .. } => cleanup::unlink(path)?,
    }
    Ok(())
}

pub(crate) async fn expiry_loop(state: Arc<EngramState>) {
    let hour = Duration::from_secs(60 * 60);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + hour, hour);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let state = Arc::clone(&state);
        match tokio::task::spawn_blocking(move || expire_idle(&state)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(
                    error = %error,
                    "could not clean up unfinished archive imports; trying again in an hour"
                )
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "cleaning up unfinished archive imports stopped unexpectedly; trying again in \
                    an hour"
                )
            }
        }
    }
}

fn expire_idle(state: &EngramState) -> std::result::Result<(), CleanupError> {
    let (Some(store), Some(keystore)) = (&state.store, &state.keystore) else {
        return Ok(());
    };
    expire_at(state, store, &keystore.data_dir(), now())
}

fn expire_at(
    state: &EngramState,
    store: &EngramStore,
    data_dir: &Path,
    now: u64,
) -> std::result::Result<(), CleanupError> {
    let Some(cutoff) = now.checked_sub(IDLE_SECONDS) else {
        return Ok(());
    };
    for (id, last_activity) in store.idle_archive_uploads(cutoff)? {
        let lock = state.hub_cuts.archive_uploads.parts.for_id(id);
        let _guard = lock.lock().unwrap();
        let note = idle_note(data_dir, id);
        // A sleep or a clock jump may have made this the first look in days.
        // Remember the observed activity too: any new upload invalidates it.
        let mut bytes = [0; 16];
        let seen = File::open(&note)
            .and_then(|mut file| file.read_exact(&mut bytes))
            .is_ok()
            .then(|| {
                (
                    u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                    u64::from_le_bytes(bytes[8..].try_into().unwrap()),
                )
            });
        if let Some((observed, first)) =
            seen.filter(|&(observed, first)| observed == last_activity && first <= now)
        {
            if now - first >= IDLE_SECONDS && store.expire_archive_upload(id, observed)? {
                cleanup::unlink(&part(data_dir, id))?;
                cleanup::unlink(&note)?;
            }
        } else {
            bytes[..8].copy_from_slice(&last_activity.to_le_bytes());
            bytes[8..].copy_from_slice(&now.to_le_bytes());
            let writing = note.with_extension("idle-writing");
            cleanup::unlink(&writing)?;
            engram_core::durability::replace(&writing, &note, |file| file.write_all(&bytes))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
