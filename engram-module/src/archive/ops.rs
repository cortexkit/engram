use std::cell::OnceCell;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use engram_core::archive_file::{
    AccountKey, ArchiveLabel, ArchiveReader, OpenError, OpenKey, Protection,
};
use engram_core::wire_hex;
use engram_store::archives::ArchiveRecord;
use engram_store::{EngramStore, EngramStoreError};
use serde_json::{json, Value};

use super::{cleanup, cloud_backup_account, new_archives_use_account_keys};
use crate::enrollment::chain::{hex16, hex32, hex_bytes};
use crate::keystore::Keystore;
use crate::session_door::ARCHIVE_MANAGEMENT_REFUSALS;
use crate::EngramState;

pub(crate) const LIST_OP: &str = "archive.list";
pub(crate) const READ_OP: &str = "archive.read";
pub(crate) const DELETE_OP: &str = "archive.delete";
const READ_LIMIT: u64 = 1024 * 1024;

type Id = [u8; 16];
type Refusal = (String, String);
type Result<T> = std::result::Result<T, Refusal>;

fn internal(error: impl ToString) -> Refusal {
    ("internal_error".into(), error.to_string())
}

fn invalid(message: &'static str) -> Refusal {
    ("invalid_request".into(), message.into())
}

fn not_found() -> Refusal {
    ("archive_not_found".into(), "archive not found".into())
}

fn read_error(error: io::Error) -> Refusal {
    match error.kind() {
        io::ErrorKind::NotFound => not_found(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            ("archive_unreadable".into(), "damaged".into())
        }
        _ => internal(error),
    }
}

fn archive_id(params: &Value) -> Result<Id> {
    params["archiveId"]
        .as_str()
        .and_then(wire_hex::decode)
        .ok_or_else(|| invalid("archiveId must be 32 lowercase hex characters"))
}

fn storage(state: &EngramState) -> Result<(&EngramStore, std::path::PathBuf)> {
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

fn open_sized_file(path: &Path, size: u64) -> io::Result<File> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn list_label<'a>(
    data_dir: &Path,
    record: &ArchiveRecord,
    backup_account: Option<Id>,
    keys: impl FnOnce() -> Option<&'a Keystore>,
) -> std::result::Result<ArchiveLabel, OpenError> {
    let path = cleanup::Paths::new(data_dir, record.archive_id).published;
    let file = open_sized_file(&path, record.size).map_err(|_| OpenError::Damaged)?;
    let reader = ArchiveReader::read_header(file, Some(record.archive_id))?;
    let Protection::AccountKeys { account_id, epoch } = reader.header().protection else {
        return Err(OpenError::Password);
    };
    let backup_account = backup_account.ok_or(OpenError::ProtectionUnavailable)?;
    if backup_account != account_id {
        return Err(OpenError::Account);
    }
    let key = keys()
        .filter(|ks| ks.is_cloud_enrollment() && ks.account_id == account_id)
        .and_then(|ks| ks.bmk_ref_for_epoch(epoch))
        .map(|master_key| AccountKey {
            account_id,
            epoch,
            master_key,
        });
    // Header open authenticates the manifest without reading any stream frames.
    let opened = reader.open(OpenKey::AccountKeys(key))?;
    Ok(opened.manifest().label.clone())
}

/// How many finished archives on this computer only the keys of `account` open.
pub(crate) fn files_of_account(state: &EngramState, account: Id) -> Result<u64> {
    let (store, data_dir) = storage(state)?;
    let belongs = |record: &ArchiveRecord| {
        let path = cleanup::Paths::new(&data_dir, record.archive_id).published;
        open_sized_file(&path, record.size)
            .ok()
            .and_then(|file| ArchiveReader::read_header(file, Some(record.archive_id)).ok())
            .is_some_and(|reader| {
                matches!(reader.header().protection,
                    Protection::AccountKeys { account_id, .. } if account_id == account)
            })
    };
    let records = store.archive_records().map_err(internal)?;
    Ok(records.iter().filter(|record| belongs(record)).count() as u64)
}

pub(crate) fn list(state: &EngramState) -> Result<Value> {
    let (store, data_dir) = storage(state)?;
    let backup_account = cloud_backup_account(state).map_err(internal)?;
    let protection = if new_archives_use_account_keys(state).map_err(internal)? {
        "account_keys"
    } else {
        "password"
    };
    let keys = OnceCell::new();
    let archives: Vec<_> = store
        .archive_records()
        .map_err(internal)?
        .into_iter()
        .map(|record| {
            let label = list_label(&data_dir, &record, backup_account, || {
                keys.get_or_init(|| state.enrollment()).as_ref()
            });
            let mut row = json!({
                "archiveId": hex16(&record.archive_id),
                "createdAt": record.created_at,
                "size": record.size,
                "protection": record.protection,
                "spent": record.spent,
                "locked": label.is_err(),
            });
            match label {
                Ok(label) => row["label"] = json!(label),
                Err(error) => {
                    row["reason"] = json!(match error {
                        OpenError::Damaged => "damaged",
                        OpenError::Password => "password",
                        OpenError::Account => "account",
                        OpenError::ProtectionUnavailable => "protection_unavailable",
                    });
                }
            }
            row
        })
        .collect();
    Ok(json!({"protection": protection, "archives": archives}))
}

pub(crate) fn read(state: &EngramState, params: &Value) -> Result<Value> {
    let id = archive_id(params)?;
    let offset = params["offset"]
        .as_u64()
        .ok_or_else(|| invalid("offset must be a nonnegative integer"))?;
    let length = params["length"]
        .as_u64()
        .filter(|&length| length <= READ_LIMIT)
        .ok_or_else(|| invalid("length must be an integer between 0 and 1048576"))?;
    let (store, data_dir) = storage(state)?;
    let (record, mut file) = {
        // Pair the record with an open handle before a delete or re-import
        // can replace the final name. The read itself doesn't hold the lock.
        let lock = state.hub_cuts.archive_locks.for_id(id);
        let _guard = lock.lock().unwrap();
        let record = store
            .archive_record(id)
            .map_err(internal)?
            .ok_or_else(not_found)?;
        if offset > record.size {
            return Err(invalid("offset is past the end of the archive"));
        }
        let path = cleanup::Paths::new(&data_dir, id).published;
        let file = open_sized_file(&path, record.size).map_err(read_error)?;
        (record, file)
    };

    let length = length.min(record.size - offset) as usize;
    let mut bytes = vec![0; length];
    if length != 0 {
        file.seek(SeekFrom::Start(offset)).map_err(read_error)?;
        file.read_exact(&mut bytes).map_err(read_error)?;
    }
    Ok(
        json!({"bytes": hex_bytes(&bytes), "totalSize": record.size, "sha256": hex32(&record.sha256)}),
    )
}

fn delete_error(error: EngramStoreError) -> Refusal {
    if let EngramStoreError::Conflict(conflict) = &error {
        if let Some(refusal) = ARCHIVE_MANAGEMENT_REFUSALS
            .iter()
            .find(|r| r.code == conflict.reason && r.methods.contains(&DELETE_OP))
        {
            return (refusal.code.into(), refusal.meaning.into());
        }
    }
    internal(error)
}

pub(crate) fn delete(state: &EngramState, params: &Value) -> Result<Value> {
    let id = archive_id(params)?;
    let (store, data_dir) = storage(state)?;
    let lock = state.hub_cuts.archive_locks.for_id(id);
    let _guard = lock.lock().unwrap();
    store.delete_archive_record(id).map_err(delete_error)?;
    cleanup::unlink(&cleanup::Paths::new(&data_dir, id).published).map_err(internal)?;
    Ok(json!({}))
}

#[cfg(test)]
mod tests;
