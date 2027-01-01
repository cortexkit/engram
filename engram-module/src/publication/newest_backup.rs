//! A note of this computer's newest uploaded backup, beside the database.
//!
//! The database is replaced by an earlier copy when an update is undone, and by
//! an empty one when it was damaged. It then doesn't know the backups uploaded
//! since, and the newest one in the cloud looks as if another computer had made
//! it. The cloud can't tell the two apart: a computer that was set up from a
//! copy of this disk signs with the same key. Only something on this disk that
//! isn't part of the database can.
//!
//! The note settles nothing about the cloud. Every comparison with the cloud
//! stays as it is, and the copy of a disk has a copy of the note, which names
//! nothing that the other computer uploaded later.

use crate::*;
use engram_store::{EarlierWipes, GenerationRow, GenerationTrigger};

pub(crate) const FILE: &str = "newest-backup.json";
const TEMPORARY: &str = "newest-backup.json.tmp";

/// Fields that a newer program adds are ignored here, and an older program
/// ignores the file. It holds no secrets.
#[derive(serde::Serialize, serde::Deserialize)]
struct NewestBackup {
    account_id: [u8; 16],
    device_pseudonym: [u8; 16],
    /// The newest wipe of the account's backups that this computer had dealt with
    /// by then, as a position in the account's signed history.
    #[serde(default)]
    settled_wipe: Option<u64>,
    /// The newest deletion for lack of credit that it had dealt with, in Unix
    /// milliseconds.
    #[serde(default)]
    credit_deletion: Option<u64>,
    /// When the cloud confirmed the backup, in Unix seconds.
    published_at: u64,
    backup: GenerationRow,
    trigger: Option<GenerationTrigger>,
}

/// Note that the cloud confirmed `generation`. Call it before the database
/// records the same: after a crash in between, the backup still waits in the
/// database, and the next upload finds it in the cloud. The other way round, the
/// database could be put back without anything here to go on from.
///
/// A failure doesn't concern the backup, which is uploaded, so it is only logged.
pub(crate) fn remember(
    store: &engram_store::EngramStore,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    generation: &GenerationRow,
    uploads: Option<(u64, u64)>,
) {
    // Not from `ks`, which can be hours old after a long upload.
    let settled_wipe = kf
        .reporting_enrollment(false)
        .ok()
        .flatten()
        .map(|report| report.state.settled_cloud_wipe());
    if settled_wipe.is_some_and(|wipe| !note_wipe_in_database(store, wipe)) {
        return;
    }
    let recorded = store
        .generation_with_trigger(generation.device_seq)
        .ok()
        .flatten();
    let note = NewestBackup {
        account_id: ks.account_id,
        device_pseudonym: ks.device_pseudonym,
        settled_wipe: settled_wipe.flatten(),
        credit_deletion: store.adopted_credit_wipe_at(ks.account_id).ok().flatten(),
        published_at: unix_now_secs().max(0) as u64,
        backup: GenerationRow {
            published: true,
            uploaded_bytes: uploads.map(|(bytes, _)| bytes),
            uploaded_objects: uploads.map(|(_, objects)| objects),
            // A run uploads the row that it has just made, which has no time yet.
            created_at: recorded
                .as_ref()
                .map_or(generation.created_at, |(row, _)| row.created_at),
            ..generation.clone()
        },
        trigger: recorded.and_then(|(_, trigger)| trigger),
    };
    if let Err(error) = write(&kf.data_dir(), &note) {
        tracing::warn!(
            error = %error,
            "could not note the newest uploaded backup beside the database"
        );
    }
}

/// The cloud still has the uploaded backup `manifest` although this computer takes a
/// wipe, or a deletion for lack of credit, into account only now. So that backup was
/// made after it, and the note of it stays right. Call it before the wipe or the
/// deletion is recorded as dealt with, and with the run guard held.
pub(crate) fn outlived(
    store: &engram_store::EngramStore,
    kf: &keystore::KeystoreFile,
    manifest: [u8; 16],
    wipe: Option<u64>,
    credit_deletion: Option<u64>,
) {
    if wipe.is_some() && !note_wipe_in_database(store, wipe) {
        return;
    }
    let data_dir = kf.data_dir();
    let update = || {
        let note = read(&data_dir)?.filter(|note| note.backup.manifest_object_id == manifest);
        let Some(mut note) = note else {
            return Ok(());
        };
        note.settled_wipe = note.settled_wipe.max(wipe);
        note.credit_deletion = note.credit_deletion.max(credit_deletion);
        write(&data_dir, &note)
    };
    if let Err(error) = update() {
        tracing::warn!(
            error = %error,
            "could not note that the newest uploaded backup is from after a wipe"
        );
    }
}

/// Returns whether it worked. The note may only name a wipe that the database knows,
/// or the next start would take this database for a copy from before the wipe and
/// clear its list of backups.
fn note_wipe_in_database(store: &engram_store::EngramStore, wipe: Option<u64>) -> bool {
    match store.note_backups_after_wipe(wipe) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not note the newest backup wipe in the database"
            );
            false
        }
    }
}

fn write(data_dir: &Path, note: &NewestBackup) -> std::io::Result<()> {
    use std::io::Write as _;

    let body = serde_json::to_vec(note)?;
    let temporary = data_dir.join(TEMPORARY);
    // Only a crash leaves one behind. Whoever writes the note holds the run
    // guard, so nobody else is using it.
    remove_if_present(&temporary)?;
    engram_core::durability::replace(&temporary, &data_dir.join(FILE), |file| {
        file.write_all(&body)
    })
}

fn read(data_dir: &Path) -> std::io::Result<Option<NewestBackup>> {
    match std::fs::read(data_dir.join(FILE)) {
        Ok(body) => Ok(Some(serde_json::from_slice(&body)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn for_repair(
    data_dir: &Path,
) -> std::io::Result<Option<engram_store::repair::NotedBackup>> {
    use engram_store::repair::{EnrolledComputer, NotedBackup};

    // A broken link is a file we cannot read, not the absence of a note.
    match data_dir.join(FILE).symlink_metadata() {
        Ok(meta) if !meta.is_file() => return Err(std::io::Error::other("not a plain file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => (),
    }
    Ok(read(data_dir)?.map(|note| NotedBackup {
        computer: EnrolledComputer {
            account_id: note.account_id,
            device: note.device_pseudonym,
        },
        number: note.backup.device_seq,
    }))
}

/// Delete the note. Call it before the database's list of backups is cleared on
/// purpose, or the next start would bring back the newest one.
pub(crate) fn forget(kf: &keystore::KeystoreFile) -> Result<(), (String, String)> {
    let data_dir = kf.data_dir();
    let delete = || {
        remove_if_present(&data_dir.join(TEMPORARY))?;
        if remove_if_present(&data_dir.join(FILE))? {
            engram_core::durability::directory_barrier(&data_dir)?;
        }
        Ok::<_, std::io::Error>(())
    };
    delete().map_err(|error| {
        (
            "local_cleanup_failed".into(),
            format!("removing the note of the newest uploaded backup: {error}"),
        )
    })
}

/// Returns whether there was a file.
fn remove_if_present(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

impl EngramState {
    /// Add the backup in the note to a database that doesn't know it.
    pub(crate) fn adopt_newest_backup(&self) {
        match self.try_adopt_newest_backup() {
            Ok(None) => {}
            Ok(Some((generation, deleted))) => {
                // As long as the database didn't know this backup, a run may have
                // stopped at it as if another computer had made it. If there really
                // is another computer, the next backup finds that out again.
                self.end_copied_state();
                tracing::info!(
                    generation_ref = generation,
                    "the local database was older than this computer's newest uploaded backup; \
                    going on from that backup"
                );
                if deleted > 0 {
                    tracing::info!(
                        n_generations = deleted,
                        "deleted waiting backups that can no longer be uploaded, because a newer \
                        one already is"
                    );
                }
            }
            Err(detail) => tracing::warn!(
                detail = %detail,
                "the note of the newest uploaded backup could not be used; going on with the \
                backups in the local database"
            ),
        }
    }

    /// The number of the backup that was added, and how many waiting ones went.
    fn try_adopt_newest_backup(&self) -> Result<Option<(u64, usize)>, String> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Ok(None);
        };
        let Some(note) = read(&kf.data_dir()).map_err(|error| error.to_string())? else {
            return Ok(None);
        };
        // The vault may not answer yet at the start, and its keys aren't needed.
        let Some(enrolled) = kf
            .reporting_enrollment(false)
            .map_err(|error| format!("{error:?}"))?
            .map(|report| report.state)
            .filter(|state| {
                state.account_id == note.account_id
                    && state.device_pseudonym == note.device_pseudonym
            })
        else {
            return Ok(None);
        };
        // A program from before the note clears the list after a wipe and leaves
        // the note. The backup in it is gone from the cloud then.
        let credit_deletion = store
            .adopted_credit_wipe_at(note.account_id)
            .map_err(|error| error.to_string())?;
        if enrolled.settled_cloud_wipe() > note.settled_wipe
            || credit_deletion > note.credit_deletion
        {
            forget(kf).map_err(|(_, detail)| detail)?;
            tracing::info!(
                "deleted the note of the newest uploaded backup, because the account's backups \
                were wiped after it was written"
            );
            return Ok(None);
        }
        let wipes = EarlierWipes {
            account_id: note.account_id,
            wipe: note.settled_wipe,
            credit_deletion: note.credit_deletion,
        };
        if store
            .is_from_before(&wipes)
            .map_err(|error| error.to_string())?
        {
            // This database also says that conversations are uploaded whose copies the
            // wipe removed. Dealing with the wipe once more compares them.
            kf.reopen_cloud_wipe(note.account_id)
                .map_err(|error| format!("{error:?}"))?;
        }
        let deleted = store
            .adopt_published_generation(&note.backup, note.trigger, note.published_at, &wipes)
            .map_err(|error| error.to_string())?;
        Ok(deleted.map(|deleted| (note.backup.device_seq, deleted)))
    }
}
