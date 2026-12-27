//! Going on from an uploaded backup that this database doesn't know, because an
//! earlier copy of the database was put back or an empty one took its place.

use super::{
    backup_wipe, clear_publication_rows, fixed_bytes, get_optional_unsigned, get_unsigned, sql_u64,
    store_conflict, EngramStore, EngramStoreError, GenerationRow, GenerationTrigger,
    GENERATION_COLUMNS,
};
use rusqlite::{params, Connection, OptionalExtension};

/// Remove a waiting backup with everything that depends on it, and keep its
/// identity as a tombstone. Does nothing if there is no such backup, and
/// refuses one that was uploaded.
pub(super) fn retire_generation(
    conn: &Connection,
    device_seq: u64,
    cause: &str,
) -> rusqlite::Result<()> {
    let generation = conn
        .query_row(
            "SELECT pub_id, commit_hash, published FROM generations WHERE device_seq = ?1",
            params![sql_u64(device_seq)?],
            |row| {
                Ok((
                    fixed_bytes::<16>(row.get(0)?, "generation pub_id must be 16 bytes")?,
                    fixed_bytes::<32>(row.get(1)?, "generation commit_hash must be 32 bytes")?,
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((pub_id, commit_hash, published)) = generation else {
        return Ok(());
    };
    if published {
        return Err(store_conflict("published generation cannot be retired"));
    }
    clear_publication_rows(conn, device_seq)?;
    // The tombstone and DELETE share the caller's transaction. Any error
    // after the insert rolls both back rather than leaving an identity
    // gap that a cloud readback could misclassify as foreign.
    conn.execute(
        "INSERT INTO generation_retirement_tombstones
         (device_seq, pub_id, commit_hash, retired_at, cause)
         VALUES (?1, ?2, ?3, unixepoch(), ?4)",
        params![sql_u64(device_seq)?, pub_id, commit_hash, cause],
    )?;
    conn.execute(
        "DELETE FROM restore_unit_runs WHERE generation = ?1 AND state = 'completed'",
        params![sql_u64(device_seq)?],
    )?;
    let changed = conn.execute(
        "DELETE FROM generations WHERE device_seq = ?1",
        params![sql_u64(device_seq)?],
    )?;
    if changed != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(())
}

/// The outcome of a backup that was refused because the newest uploaded one under
/// this computer's entry is one that it didn't make. Another computer uses the
/// entry, too, after a copied disk.
///
/// Later runs keep this outcome (`record_capture_attempt_with_cost`), because a
/// backup that is only made here, or that can't reach the cloud, says nothing
/// about it. `EngramStore::end_copied_state` ends it, and so does a wipe that
/// isn't finished.
pub const COPIED_COMPUTER_CODE: &str = "cloud_equivocation_detected";

/// Forget the refusals with `COPIED_COMPUTER_CODE`, of a capture and of an upload.
/// They no longer count as failed tries, either, so the schedule goes on.
pub(super) fn end_copied_state(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE capture_attempt_latch SET outcome_code=NULL, detail=NULL,
             consecutive_failures=0, streak_started_at=NULL, measured_attempts=0,
             streak_bytes_read=NULL, streak_bytes_written=NULL, attempt_environment=NULL,
             failure_phase=NULL, recovered_at=unixepoch(), recovery_reason='newest_backup_known'
          WHERE id=1 AND outcome_code IN (?1, 'publish_'||?1)",
        [COPIED_COMPUTER_CODE],
    )?;
    conn.execute(
        "DELETE FROM last_publish_failure WHERE code='publish_'||?1",
        [COPIED_COMPUTER_CODE],
    )?;
    Ok(())
}

/// What had last removed all backups of the account when a backup was uploaded, as
/// far as this computer had dealt with it.
#[derive(Clone, Copy, Debug)]
pub struct EarlierWipes {
    pub account_id: [u8; 16],
    /// A wipe, as a position in the account's signed history.
    pub wipe: Option<u64>,
    /// A deletion for lack of credit, in Unix milliseconds.
    pub credit_deletion: Option<u64>,
}

/// Whether this database is a copy from before one of `wipes`.
///
/// `backups_after_wipe` is the wipe before the newest backup here. A database that
/// was last used before that column existed doesn't say, and counts as a newer one.
fn is_from_before(conn: &Connection, wipes: &EarlierWipes) -> rusqlite::Result<bool> {
    let (after_wipe, credit_deletion): (Option<u64>, Option<u64>) = conn.query_row(
        "SELECT backups_after_wipe,
                CASE WHEN adopted_credit_wipe_account=?1 THEN adopted_credit_wipe_at_ms END
         FROM generation_seq_watermark WHERE id=1",
        [wipes.account_id],
        |row| {
            Ok((
                get_optional_unsigned(row, 0)?,
                get_optional_unsigned(row, 1)?,
            ))
        },
    )?;
    Ok(after_wipe.is_some_and(|after_wipe| {
        wipes.wipe.unwrap_or(0) > after_wipe || wipes.credit_deletion > credit_deletion
    }))
}

/// Remove the uploaded backups that this database lists, if it is a copy from before
/// one of `wipes`. They are gone from the cloud, and their numbers may belong to
/// other backups by now. Waiting ones stay: the program that ran on the copy may have
/// made them after the wipe.
fn remove_wiped_backups(conn: &Connection, wipes: &EarlierWipes) -> rusqlite::Result<()> {
    if !is_from_before(conn, wipes)? {
        return Ok(());
    }
    conn.execute("DELETE FROM generations WHERE published=1", [])?;
    conn.execute(
        "UPDATE generation_seq_watermark
         SET backups_after_wipe=MAX(backups_after_wipe,?1) WHERE id=1",
        [sql_u64(wipes.wipe.unwrap_or(0))?],
    )?;
    if let Some(at) = wipes.credit_deletion {
        backup_wipe::advance_credit_marker(conn, wipes.account_id, sql_u64(at)?)?;
    }
    Ok(())
}

fn json<T: serde::Serialize>(value: &Option<T>) -> Result<Option<Vec<u8>>, EngramStoreError> {
    value
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|error| EngramStoreError::InvalidData(format!("serializing a backup: {error}")))
}

impl EngramStore {
    /// The newest uploaded backup under this computer's entry is one that this
    /// database knows, or a wipe has left none.
    pub fn end_copied_state(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(end_copied_state)
    }

    /// Whether this database is a copy from before one of `wipes`. Its records of
    /// uploads then describe copies that are gone.
    pub fn is_from_before(&self, wipes: &EarlierWipes) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| is_from_before(conn, wipes))
            .map_err(Into::into)
    }

    /// Note the newest wipe that this computer has dealt with, before an uploaded
    /// backup is recorded. If a copy of this database is put back after a later wipe,
    /// that shows that its backups are gone (see `remove_wiped_backups`).
    pub fn note_backups_after_wipe(&self, wipe: Option<u64>) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE generation_seq_watermark SET backups_after_wipe=?1 WHERE id=1",
                [sql_u64(wipe.unwrap_or(0))?],
            )?;
            Ok(())
        })
    }

    /// Add an uploaded backup that this database doesn't know, so that the next
    /// one builds on it and gets a number above it. `published_at` is in Unix
    /// seconds, and `wipes` is from the time of the upload. The caller vouches that
    /// the cloud confirmed `row`. Uploaded backups that a later wipe removed go first.
    ///
    /// Returns `None`, changing nothing, if the database knows this backup or a
    /// newer uploaded one. It also does if this very backup waits here: then only
    /// the note of its upload is missing, and the next upload asks the cloud and
    /// writes it.
    ///
    /// Any other waiting backup up to this number can never be uploaded, so it
    /// goes. Returns how many did. A full one stays if only a partial one has
    /// overtaken it, because nothing newer holds what it captured. It still goes if
    /// it has the very number of `row`, which only one backup can have.
    pub fn adopt_published_generation(
        &self,
        row: &GenerationRow,
        trigger: Option<GenerationTrigger>,
        published_at: u64,
        wipes: &EarlierWipes,
    ) -> Result<Option<usize>, EngramStoreError> {
        let capture_skips = json(&row.capture_skips)?;
        let closure_entries = json(&row.generation_closure_entries)?;
        let entry_new = json(&row.entry_new)?;
        self.with_conn_fenced(|conn| {
            let seq = sql_u64(row.device_seq)?;
            remove_wiped_backups(conn, wipes)?;
            let known: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM generations WHERE (published=1 AND device_seq>=?1)
                     OR (device_seq=?1 AND pub_id=?2 AND commit_hash=?3))",
                params![seq, row.pub_id, row.commit_hash],
                |found| found.get(0),
            )?;
            if known {
                return Ok(None);
            }
            let waiting = conn
                .prepare(
                    "SELECT device_seq FROM generations WHERE published=0 AND
                         (device_seq=?1 OR (device_seq<?1 AND (?2 OR NOT full_backup)))",
                )?
                .query_map(params![seq, row.full_backup], |found| {
                    get_unsigned(found, 0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let deleted = waiting.len();
            for device_seq in waiting {
                retire_generation(conn, device_seq, "older_than_the_uploaded_backup")?;
            }
            // The triggers on this table keep the counts for status and history.
            conn.execute(
                &format!(
                    "INSERT INTO generations ({GENERATION_COLUMNS}, published_at, trigger)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,1,?13,?14,?15,?16,?17,?18,?19,?20,?21)"
                ),
                params![
                    seq,
                    row.pub_id,
                    row.commit_hash,
                    row.manifest_object_id,
                    row.key_epoch,
                    row.chunk_policy.as_str(),
                    sql_u64(row.entry_count)?,
                    sql_u64(row.staged_bytes)?,
                    row.uploaded_bytes.map(sql_u64).transpose()?,
                    row.uploaded_objects.map(sql_u64).transpose()?,
                    capture_skips,
                    sql_u64(row.created_at)?,
                    row.generation_closure_objects.map(sql_u64).transpose()?,
                    closure_entries,
                    row.reused_objects.map(sql_u64).transpose()?,
                    row.new_objects.map(sql_u64).transpose()?,
                    row.new_bytes.map(sql_u64).transpose()?,
                    entry_new,
                    row.full_backup,
                    sql_u64(published_at)?,
                    trigger.map(GenerationTrigger::as_str),
                ],
            )?;
            // A module whose catalog was rejected counts as repaired once a newer
            // full backup exists. Nothing here says whether this one was made with
            // the catalog in order, so an open rejection moves along with it and
            // the next full backup decides.
            conn.execute(
                "UPDATE descriptor_rejection_latch SET rejected_generation=?1
                  WHERE id=1 AND COALESCE(rejected_generation,0) >=
                      (SELECT captured_through FROM generation_seq_watermark WHERE id=1)",
                [seq],
            )?;
            conn.execute(
                "UPDATE generation_seq_watermark
                    SET reserved_through=MAX(reserved_through,?1),
                        captured_through=MAX(captured_through,?1)
                  WHERE id=1",
                [seq],
            )?;
            Ok(Some(deleted))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::store, ChunkPolicy, GenerationCaptureSkip, GenerationCaptureSkipCause,
        GenerationClosureAccounting, GenerationEntryNew,
    };
    use std::collections::BTreeMap;

    const NO_WIPE: EarlierWipes = EarlierWipes {
        account_id: [7; 16],
        wipe: None,
        credit_deletion: None,
    };

    /// Record a backup that waits. All its identities are made of `byte`.
    fn waiting(store: &EngramStore, byte: u8) -> u64 {
        let accounting = GenerationClosureAccounting {
            objects: 7,
            entry_objects: BTreeMap::from([("mod/tree".into(), 7)]),
            reused_objects: 3,
            entry_new: Some(BTreeMap::from([(
                "mod/tree".into(),
                GenerationEntryNew {
                    new_objects: 4,
                    new_bytes: 400,
                },
            )])),
            new_objects: None,
            new_bytes: None,
        };
        let skip = GenerationCaptureSkip {
            entry_id: "mod/other".into(),
            cause: GenerationCaptureSkipCause::FileUnreadable,
            reason: "locked".into(),
            repo_limit: None,
        };
        store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [byte; 16],
                [byte; 32],
                [byte.wrapping_add(100); 16],
                2,
                ChunkPolicy::ContentDefined,
                5,
                900,
                &[skip],
                Some(&accounting),
            )
            .unwrap()
    }

    /// An uploaded backup with every field filled in, as the computer that made
    /// it recorded it.
    fn uploaded(byte: u8, seq: u64) -> GenerationRow {
        let (dir, other) = store();
        for earlier in 1..seq {
            waiting(&other, 200 + earlier as u8);
        }
        assert_eq!(waiting(&other, byte), seq);
        other.complete_publication(seq, 55, 6, 0, [0; 16]).unwrap();
        let mut row = other.generation(Some(seq)).unwrap().unwrap();
        row.created_at = 50;
        drop(other);
        std::fs::remove_dir_all(dir).unwrap();
        row
    }

    /// What the triggers maintain has to equal a count over the table itself.
    fn counts_are_right(store: &EngramStore) {
        let (staged, waiting, published): (u64, u64, usize) = store
            .inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(published=0),0), COALESCE(SUM(published=1),0)
                     FROM generations",
                    [],
                    |row| {
                        Ok((
                            get_unsigned(row, 0)?,
                            get_unsigned(row, 1)?,
                            get_unsigned(row, 2)?,
                        ))
                    },
                )
            })
            .unwrap();
        let stats = store.generation_stats().unwrap();
        assert_eq!((stats.staged, stats.staged_unpublished), (staged, waiting));
        assert_eq!(store.published_history(0).unwrap().sample_count, published);
    }

    #[test]
    fn an_uploaded_backup_is_added_and_the_older_waiting_ones_go() {
        let (dir, store) = store();
        waiting(&store, 1);
        store.complete_publication(1, 0, 0, 0, [0; 16]).unwrap();
        for byte in 2..=4 {
            waiting(&store, byte);
        }
        let row = uploaded(9, 3);

        assert_eq!(
            store
                .adopt_published_generation(&row, Some(GenerationTrigger::Manual), 60, &NO_WIPE)
                .unwrap(),
            Some(2)
        );

        assert_eq!(
            store.generation_with_trigger(3).unwrap(),
            Some((row.clone(), Some(GenerationTrigger::Manual)))
        );
        assert_eq!(store.newest_published_generation().unwrap(), Some(row));
        assert_eq!(
            store.generation(Some(2)).unwrap(),
            None,
            "older than the uploaded one"
        );
        assert!(
            store
                .generation_retirement_tombstone([3; 32])
                .unwrap()
                .is_some(),
            "the waiting backup that had the same number"
        );
        assert!(store.generation(Some(4)).unwrap().is_some(), "newer");
        counts_are_right(&store);
        let next = store.reserve_generation().unwrap();
        assert_eq!(next.device_seq(), 5, "number 4 is taken");
        assert_eq!(next.parent_commit_hash(), Some([9; 32]));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The program that ran on the earlier database may have made it after the
    /// backup of one project was uploaded, and nothing else holds what it captured.
    #[test]
    fn a_waiting_full_backup_that_only_a_partial_one_overtook_stays() {
        let (dir, store) = store();
        waiting(&store, 1);
        store.complete_publication(1, 0, 0, 0, [0; 16]).unwrap();
        for byte in 2..=4 {
            waiting(&store, byte);
        }
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE generations SET full_backup=0 WHERE device_seq=2",
                    [],
                )
            })
            .unwrap();
        let mut row = uploaded(9, 4);
        row.full_backup = false;

        let deleted = store
            .adopt_published_generation(&row, None, 60, &NO_WIPE)
            .unwrap();

        assert_eq!(deleted, Some(2));
        let byte = |seq| {
            let row = store.generation(Some(seq)).unwrap();
            row.map(|row| row.pub_id[0])
        };
        assert_eq!(byte(2), None, "a partial one");
        assert_eq!(byte(3), Some(3), "a full one");
        assert_eq!(byte(4), Some(9), "the number belongs to the uploaded one");
        counts_are_right(&store);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Numbers start again after a wipe, so the old list can end above or below the
    /// newest backup, and an old backup can have the number of a new one.
    #[test]
    fn the_uploaded_backups_of_a_database_from_before_a_wipe_go() {
        let wipe = |wipe, credit_deletion| EarlierWipes {
            wipe,
            credit_deletion,
            ..NO_WIPE
        };
        for newest in [2, 3, 5] {
            for (noted, wipes, wiped) in [
                (Some(None), wipe(Some(8), None), true),
                (Some(Some(6)), wipe(Some(8), None), true),
                (Some(Some(8)), wipe(Some(8), None), false),
                (Some(Some(8)), wipe(Some(8), Some(900)), true),
                // The program before that column wrote this list.
                (None, wipe(Some(8), Some(900)), false),
            ] {
                let case = format!("{newest}, {noted:?}, {wipes:?}");
                let (dir, store) = store();
                for byte in 1..=4 {
                    waiting(&store, byte);
                }
                for seq in 1..=3 {
                    store.complete_publication(seq, 0, 0, 0, [0; 16]).unwrap();
                }
                if let Some(noted) = noted {
                    store.note_backups_after_wipe(noted).unwrap();
                }
                let row = uploaded(9, newest);
                let adopt = || {
                    store
                        .adopt_published_generation(&row, None, 60, &wipes)
                        .unwrap()
                };
                assert_eq!(store.is_from_before(&wipes).unwrap(), wiped, "{case}");
                adopt();
                assert!(!store.is_from_before(&wipes).unwrap(), "{case}");

                let known: Vec<_> = (1..=5)
                    .filter_map(|seq| store.generation(Some(seq)).unwrap())
                    .map(|row| row.pub_id[0])
                    .collect();
                // The waiting one goes only if the new one has a higher number.
                let expected = match (wiped, newest) {
                    (true, 5) => vec![9],
                    (true, _) => vec![9, 4],
                    (false, 5) => vec![1, 2, 3, 9],
                    (false, _) => vec![1, 2, 3, 4],
                };
                assert_eq!(known, expected, "{case}");
                counts_are_right(&store);
                assert_eq!(adopt(), None, "{case}: nothing left to do");
                let next = store.reserve_generation().unwrap();
                assert!(next.device_seq() > 4, "{case}: no number is used twice");
                drop(store);
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn an_empty_database_goes_on_above_the_uploaded_backup() {
        let (dir, store) = store();
        let row = uploaded(9, 3);
        assert_eq!(
            store
                .adopt_published_generation(&row, Some(GenerationTrigger::Manual), 60, &NO_WIPE)
                .unwrap(),
            Some(0)
        );
        counts_are_right(&store);
        let stats = store.generation_stats().unwrap();
        assert_eq!(stats.last_published, Some(3));
        assert_eq!(stats.last_publish_unix, Some(60));
        assert_eq!(store.latest_full_capture_unix().unwrap(), 50);
        let next = store.reserve_generation().unwrap();
        assert_eq!(next.device_seq(), 4);
        assert_eq!(next.parent_commit_hash(), Some([9; 32]));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_backup_that_the_database_knows_changes_nothing() {
        let (dir, store) = store();
        for byte in 1..=3 {
            waiting(&store, byte);
        }
        let rows = || {
            (1..=4)
                .map(|seq| store.generation(Some(seq)).unwrap())
                .collect::<Vec<_>>()
        };
        // Only the note that this one was uploaded is missing.
        let before = rows();
        let own = before[2].clone().unwrap();
        let adopt = |row: &GenerationRow| {
            store
                .adopt_published_generation(row, None, 60, &NO_WIPE)
                .unwrap()
        };
        assert_eq!(adopt(&own), None);
        assert_eq!(rows(), before);

        store.complete_publication(3, 1, 1, 0, [0; 16]).unwrap();
        let before = rows();
        for row in [uploaded(9, 2), uploaded(9, 3)] {
            assert_eq!(adopt(&row), None);
            assert_eq!(rows(), before);
        }
        counts_are_right(&store);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_known_newest_backup_ends_the_refusal_because_of_a_copied_computer() {
        let (dir, store) = store();
        let record = |code: Option<&str>| {
            let detail = code.map(|_| "why");
            store
                .record_capture_attempt_with_cost(
                    code,
                    detail,
                    None,
                    None,
                    crate::CaptureCaller::Scheduler,
                )
                .unwrap();
            store.capture_attempt().unwrap().unwrap()
        };
        let refused = record(Some(COPIED_COMPUTER_CODE));
        assert_eq!(refused.consecutive_failures, 1);
        for (later, failures) in [
            (None, 0),
            (Some("capture_failed"), 1),
            (Some(crate::TRANSIENT_PUBLISH_UPLOAD_CODE), 1),
        ] {
            let row = record(later);
            assert_eq!(row.outcome_code, refused.outcome_code, "{later:?}");
            assert_eq!(row.detail, refused.detail, "{later:?}");
            assert_eq!(row.consecutive_failures, failures, "{later:?}");
        }

        store.end_copied_state().unwrap();
        let ended = store.capture_attempt().unwrap().unwrap();
        assert_eq!((ended.outcome_code, ended.consecutive_failures), (None, 0));
        record(Some("capture_failed"));
        store.end_copied_state().unwrap();
        let other = store.capture_attempt().unwrap().unwrap();
        assert_eq!(other.outcome_code.as_deref(), Some("capture_failed"));
        assert_eq!(other.consecutive_failures, 1);

        // After a wipe no backup is left that another computer could have made.
        record(Some(COPIED_COMPUTER_CODE));
        store.wipe_backup_plane().unwrap();
        let wiped = store.capture_attempt().unwrap().unwrap();
        assert_eq!(wiped.outcome_code, None);
        for wipe in [
            crate::BACKUP_WIPE_DRAINING_PUBLISH_CODE,
            crate::BACKUP_WIPE_PENDING_PUBLISH_CODE,
        ] {
            record(Some(COPIED_COMPUTER_CODE));
            store
                .put_last_publish_failure(&crate::LastPublishFailureRow {
                    generation_seq: 1,
                    code: format!("publish_{COPIED_COMPUTER_CODE}"),
                    at: 1,
                    used_bytes: None,
                    quota_bytes: None,
                })
                .unwrap();
            let waits = record(Some(wipe));
            assert_eq!(waits.outcome_code.as_deref(), Some(wipe));
            assert_eq!(waits.consecutive_failures, 0);
            assert!(store.last_publish_failure().unwrap().is_none(), "{wipe}");
        }
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_added_backup_is_no_proof_that_a_rejected_catalog_was_repaired() {
        let (dir, store) = store();
        waiting(&store, 1);
        store.complete_publication(1, 0, 0, 0, [0; 16]).unwrap();
        store
            .record_descriptor_rejection(&[("broken".into(), "bad json".into())])
            .unwrap();
        let active = || {
            store
                .descriptor_rejection_status()
                .unwrap()
                .unwrap()
                .active()
        };
        assert!(active());
        assert!(store
            .adopt_published_generation(&uploaded(9, 3), None, 60, &NO_WIPE)
            .unwrap()
            .is_some());
        assert!(active());
        waiting(&store, 4);
        assert!(!active(), "the next full backup read the catalog");
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
