//! When a project folder that didn't fit into the last backup was last saved.
//!
//! The cloud keeps the newest backup that has a folder for as long as later ones
//! lack it, unless a person lets go of that copy. So it is enough to know that
//! one backup and when it read the folder. Every capture that leaves a folder
//! out writes both down (`EarlierCopy`), and the next one hands them on. Only
//! backups of older builds have to be searched for them.

use crate::*;
use engram_core::account::{derive_entry_pseudonym_key, entry_pseudonym};
use engram_core::control::{ControlRecord, LifecycleAct, RecordBody};
use engram_store::{EarlierCopy, EngramStore, EngramStoreError, GenerationRow};

/// How many uploaded backups a search looks at. Without a record to end it, it
/// would otherwise read every backup that this computer ever made.
const LOOKED_AT: u32 = 100;
const PAGE: u32 = 10;

/// The newest uploaded backup that has `entry_id`, as far as this computer can
/// tell. `read_at` answers from the signed contents list of a backup when it
/// read the entry, in Unix microseconds. Only the newest uploaded backup is
/// sure to have that list on this computer, so it is asked about no other.
pub(crate) fn find(
    store: &EngramStore,
    entry_id: &str,
    read_at: impl Fn(&GenerationRow) -> Option<u64>,
) -> Result<EarlierCopy, EngramStoreError> {
    // The newest backup that has the entry, while its age is still unknown.
    let mut holder: Option<(u64, [u8; 16])> = None;
    let mut before = None;
    for _ in 0..LOOKED_AT / PAGE {
        let rows = store.published_generations_before(before, PAGE)?;
        for row in &rows {
            let is_newest = before.is_none();
            before = Some(row.device_seq);
            // Backups of the oldest builds don't say what they have.
            let Some(entries) = &row.generation_closure_entries else {
                return Ok(EarlierCopy::NoneKnown);
            };
            let record = record_of(row, entry_id);
            let earlier = record.and_then(|limit| limit.earlier_copy);
            if !entries.contains_key(entry_id) {
                match earlier {
                    Some(copy) if holder.is_none() => return Ok(copy),
                    // The entry was taken over from a backup that lacks it.
                    _ if holder.is_some() => return Ok(EarlierCopy::NoneKnown),
                    _ => continue,
                }
            }
            let (generation, manifest_object_id) =
                *holder.get_or_insert((row.device_seq, row.manifest_object_id));
            let taken_over_at = match earlier {
                Some(EarlierCopy::InBackup { read_at_ms, .. }) => Some(read_at_ms),
                _ => None,
            };
            let known = taken_over_at
                .or_else(|| {
                    is_newest
                        .then(|| read_at(row))
                        .flatten()
                        .map(|at| at / 1_000)
                })
                .or_else(|| was_read_by(row, entry_id).then(|| row.created_at * 1_000));
            if let Some(read_at_ms) = known {
                return Ok(match read_at_ms {
                    0 => EarlierCopy::NoneKnown,
                    read_at_ms => EarlierCopy::InBackup {
                        generation,
                        manifest_object_id,
                        read_at_ms,
                    },
                });
            }
            if !record.is_some_and(|limit| limit.carried) {
                return Ok(EarlierCopy::NoneKnown);
            }
        }
        if rows.len() < PAGE as usize {
            break;
        }
    }
    Ok(EarlierCopy::NoneKnown)
}

/// What a backup says about an entry that was too large for it.
fn record_of<'a>(
    row: &'a GenerationRow,
    entry_id: &str,
) -> Option<&'a engram_store::RepoBackupLimitSkip> {
    row.capture_skips
        .iter()
        .flatten()
        .filter(|skip| skip.entry_id == entry_id)
        .find_map(|skip| skip.repo_limit.as_ref())
}

/// Whether the record of a backup proves that it read this entry itself. The
/// backup of a single project takes all others over without saying so.
fn was_read_by(row: &GenerationRow, entry_id: &str) -> bool {
    row.full_backup
        && row.capture_skips.as_ref().is_some_and(|skips| {
            // The skip of `repo` means that there was no list of projects, so
            // all of them were taken over.
            !skips
                .iter()
                .any(|skip| skip.entry_id == "repo" || skip.entry_id == entry_id)
        })
}

impl EngramState {
    /// When this folder was last read for an uploaded backup that still has it,
    /// in Unix milliseconds. `None` if that can't be told.
    pub(crate) fn last_saved_at(
        &self,
        entry_id: &str,
        account: [u8; 16],
        device: [u8; 16],
        keys: Option<&keystore::Keystore>,
    ) -> Option<u64> {
        let store = self.store.as_ref()?;
        let read_at = |row: &GenerationRow| {
            let times = local_generation_read_times(row, self.keystore.as_ref()?, keys?).ok()?;
            times.get(entry_id).copied()
        };
        let copy = find(store, entry_id, read_at).and_then(|copy| {
            let EarlierCopy::InBackup {
                generation,
                manifest_object_id,
                read_at_ms,
            } = copy
            else {
                return Ok(None);
            };
            let is_there = store
                .generation(Some(generation))?
                .is_some_and(|row| row.published && row.manifest_object_id == manifest_object_id)
                && !store.restore_point_marked_deleted(
                    account,
                    device,
                    generation,
                    manifest_object_id,
                )?;
            Ok(is_there.then_some(read_at_ms))
        });
        copy.unwrap_or_else(|error| {
            tracing::warn!(
                error = %error,
                "could not tell when a folder that is left out of the backup was last saved"
            );
            None
        })
    }
}

/// A person let go of the last copies of entries, each named by its id and the
/// backup that has it. The cloud deletes them at some later time.
pub(crate) fn forget_released<'a>(
    store: &EngramStore,
    released: impl IntoIterator<Item = (&'a str, u64)>,
) {
    for (entry_id, rank) in released {
        // An entry whose copy can be let go isn't in the newest backup, so
        // there is no contents list to ask.
        let forgotten = find(store, entry_id, |_| None).and_then(|copy| match copy {
            EarlierCopy::InBackup { generation, .. } if generation == rank => {
                store.forget_earlier_copy(entry_id, generation)
            }
            _ => Ok(()),
        });
        if let Err(error) = forgotten {
            tracing::warn!(
                error = %error,
                "could not note that the last copy of a folder is no longer kept"
            );
        }
    }
}

/// The same for copies that any computer of the account let go of, as the
/// account's signed history says.
pub(crate) fn forget_released_in_history(
    store: &EngramStore,
    ks: &keystore::Keystore,
    chain: &[ControlRecord],
) {
    // The numbers of backups start over after a wipe.
    let since = chain
        .iter()
        .rposition(|record| matches!(record.body, RecordBody::Lifecycle(LifecycleAct::BackupWipe)))
        .map_or(0, |wipe| wipe + 1);
    let released: std::collections::BTreeSet<_> = chain[since..]
        .iter()
        .filter_map(|record| match &record.body {
            RecordBody::Lifecycle(LifecycleAct::ReleaseEntryFloors { floors }) => Some(floors),
            _ => None,
        })
        .flatten()
        .filter(|floor| floor.device == ks.device_pseudonym)
        .map(|floor| (floor.entry, floor.rank))
        .collect();
    if released.is_empty() {
        return;
    }
    let (Ok(Some(newest)), Some(bmk)) = (store.newest_full_generation(), ks.bmk_for_epoch(0))
    else {
        return;
    };
    let key = derive_entry_pseudonym_key(&bmk);
    for skip in newest.capture_skips.iter().flatten() {
        if skip.repo_limit.is_none() {
            continue;
        }
        let entry = entry_pseudonym(&key, &skip.entry_id);
        let ranks = released.range((entry, 0)..=(entry, u64::MAX));
        forget_released(
            store,
            ranks.map(|(_, rank)| (skip.entry_id.as_str(), *rank)),
        );
    }
}
