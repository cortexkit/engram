//! Archive files that the local database has no record of.
//!
//! An archive is often the only copy of a Fonso and is in no backup, and the
//! database can be newer or older than the file: `ck upgrade --undo` puts the one
//! from before the update back, a damaged one is replaced by an empty one, and a
//! person can copy a saved file into the folder. Such a file gets its record from
//! what is in it. If its Fonso is active here, the archive is still only listed,
//! like one that was imported.

use std::{
    fs::{self, File},
    io::{self, Seek},
    path::Path,
};

use engram_core::{archive_file::ArchiveReader, wire_hex};
use engram_store::{archives::ArchiveRecord, EngramStore, EngramStoreError};
use sha2::{Digest, Sha256};

use super::{
    cleanup::{self, CleanupError, Locks, Paths},
    import::read_record,
};

type Id = [u8; 16];

fn is_unknown(store: &EngramStore, id: Id) -> Result<bool, EngramStoreError> {
    Ok(store.archive_id_owner(id)?.is_none() && !store.archive_write_given_up(id)?)
}

/// The IDs in the names of these files. This opens none of them.
pub(crate) fn find(data_dir: &Path, store: &EngramStore) -> Result<Vec<Id>, CleanupError> {
    let mut found = Vec::new();
    cleanup::for_file_name(&data_dir.join("archives"), |_, name| {
        if let Some(id) = name
            .strip_suffix(".ckagent")
            .and_then(wire_hex::decode::<16>)
        {
            if is_unknown(store, id)? {
                found.push(id);
            }
        }
        Ok(())
    })?;
    Ok(found)
}

/// Record the file of this ID, unless it has got an owner or is gone by now.
/// This reads the whole file, which can be gigabytes, and nobody else can write
/// or delete this archive meanwhile.
pub(crate) fn add(
    data_dir: &Path,
    locks: &Locks,
    store: &EngramStore,
    id: Id,
) -> Result<bool, CleanupError> {
    let lock = locks.for_id(id);
    let _guard = lock.lock().unwrap();
    if !is_unknown(store, id)? {
        return Ok(false);
    }
    let path = Paths::new(data_dir, id).published;
    let record = match read(&path, id) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        result => result.map_err(|error| CleanupError::at(&path)(error.into()))?,
    };
    Ok(store.add_archive_record(&record)?)
}

fn read(path: &Path, id: Id) -> io::Result<ArchiveRecord> {
    let invalid = |message: &'static str| io::Error::new(io::ErrorKind::InvalidData, message);
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("not a plain file"));
    }
    let mut file = File::open(path)?;
    // Without a key, the lengths are all that shows a copy that was cut off.
    ArchiveReader::read_header(&file, Some(id))
        .and_then(ArchiveReader::check_lengths)
        .map_err(|_| invalid("not a complete archive with this name"))?;
    let checked = file.metadata()?.len();
    file.rewind()?;
    let mut sha256 = Sha256::new();
    let size = io::copy(&mut file, &mut sha256)?;
    if size != checked {
        return Err(invalid("the file changed while it was read"));
    }
    file.rewind()?;
    read_record(file, size, sha256.finalize().into(), Some(id))
}
