pub(crate) mod cleanup;
pub(crate) mod import;
pub(crate) mod ops;
pub(crate) mod tickets;
pub(crate) mod unknown;

#[cfg(test)]
mod secrets_tests;

use std::{
    fs::File,
    io::{self, Seek},
};

use engram_core::archive_file::{
    AccountKey, ArchiveReader, OpenError, OpenKey, OpenedArchive, Protection,
};

use crate::{
    keystore::{earlier_keys::EarlierKeys, Keystore, PersistedState},
    state::enrollment_load_failure,
    EngramState,
};

/// The operations that begin, change or remove an archive. They wait until
/// what an interrupted one left behind is cleaned up. Listing and reading
/// finished archives goes on.
pub(crate) const WAIT_FOR_CLEANUP: [&str; 5] = [
    tickets::TICKET_OP,
    ops::DELETE_OP,
    import::BEGIN_OP,
    import::APPEND_OP,
    import::COMMIT_OP,
];

pub(crate) fn require_cleanup(state: &EngramState, method: &str) -> Result<(), (String, String)> {
    use crate::hub_cut_jobs::archive::{cleanup_pending, CLEANUP_SENTENCE};
    if WAIT_FOR_CLEANUP.contains(&method) && cleanup_pending(state) {
        return Err(("unavailable".into(), CLEANUP_SENTENCE.into()));
    }
    Ok(())
}

/// Local-only enrollments have no cloud recovery copy of their backup keys.
fn backs_up_to_cloud(state: &PersistedState) -> bool {
    state.cloud_account || state.cloud_quota_bytes.is_some()
}

/// Whether a new archive is protected by the backup account's keys instead of a
/// password. A purge removed the cloud's recovery copy of those keys, so a file
/// protected by them would be lost once this computer leaves the account.
fn seals_with_account_keys(state: &PersistedState) -> bool {
    backs_up_to_cloud(state) && !state.cloud_purged
}

/// The same question while the keys may be unreadable: `archive.list` and
/// `archive.ticket` answer it without them.
pub(crate) fn new_archives_use_account_keys(state: &EngramState) -> Result<bool, String> {
    Ok(state
        .reporting_enrollment(false)?
        .is_some_and(|enrollment| seals_with_account_keys(&enrollment.state)))
}

/// Listing and restore identify the backup account even if its keys cannot
/// currently be read, and also after a purge: the keys still open the files
/// they protect. A new seal must also check key readiness.
pub(crate) fn cloud_backup_account(state: &EngramState) -> Result<Option<[u8; 16]>, String> {
    Ok(state
        .reporting_enrollment(false)?
        .filter(|enrollment| backs_up_to_cloud(&enrollment.state))
        .map(|enrollment| enrollment.state.account_id))
}

/// Open an archive file that is protected by the backup account's keys with the
/// ones of the setup here.
pub(crate) fn open_with_current_keys(
    reader: ArchiveReader<File>,
    current: Option<&Keystore>,
) -> Result<OpenedArchive<File>, OpenError> {
    let Protection::AccountKeys { account_id, epoch } = reader.header().protection else {
        return Err(OpenError::Damaged);
    };
    let current = current
        .filter(|keys| keys.is_cloud_enrollment())
        .ok_or(OpenError::ProtectionUnavailable)?;
    let key = current
        .bmk_ref_for_epoch(epoch)
        .map(|master_key| AccountKey {
            account_id: current.account_id,
            epoch,
            master_key,
        })
        .filter(|key| key.account_id == account_id);
    reader.open(OpenKey::AccountKeys(key))
}

/// Open it with the keys of a setup that this computer had before. An account
/// can have had several, each with keys of its own, and the file doesn't say
/// which one it belongs to.
pub(crate) fn open_with_earlier_keys(
    file: &File,
    archive_id: [u8; 16],
    earlier: &[EarlierKeys],
) -> io::Result<Option<OpenedArchive<File>>> {
    for keys in earlier {
        let mut file = file.try_clone()?;
        file.rewind()?;
        let Ok(reader) = ArchiveReader::read_header(file, Some(archive_id)) else {
            return Ok(None);
        };
        let Protection::AccountKeys { account_id, epoch } = reader.header().protection else {
            return Ok(None);
        };
        if keys.account_id != account_id {
            continue;
        }
        let key = keys.bmk(epoch).map(|master_key| AccountKey {
            account_id,
            epoch,
            master_key,
        });
        if let Ok(opened) = reader.open(OpenKey::AccountKeys(key)) {
            return Ok(Some(opened));
        }
    }
    Ok(None)
}

pub(crate) fn archive_seal_account(state: &EngramState) -> Result<Option<[u8; 16]>, String> {
    let Some(keystore) = &state.keystore else {
        return Ok(None);
    };
    let Some(keys) = keystore
        .load_read_only(|enrolled| {
            seals_with_account_keys(enrolled) && !state.account_is_gone(enrolled)
        })
        .map_err(|error| enrollment_load_failure(error).1)?
    else {
        return Ok(None);
    };
    keys.require_current_bmks()
        .map_err(|(_, message)| message)?;
    Ok(Some(keys.account_id))
}
