use super::*;
use std::{path::PathBuf, sync::Arc};

/// Only the fields the status and retention passes need. Keep reading the
/// same journal format as recovery, but skip plan and preparation contents.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreLocationDetail {
    pub target_root: PathBuf,
    pub keep_backup: bool,
    #[serde(default)]
    pub scratch_dirs: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub targets: BTreeMap<String, PathBuf>,
}

type Detail = Result<RestoreLocationDetail, String>;

enum LocationDetails {
    Shared(Detail),
    Legacy(BTreeMap<String, Detail>),
}

/// Current entry states and locations, without any per-file plan or evidence.
pub struct RestoreLocationRows {
    pub rows: Vec<RestoreRow>,
    details: Arc<LocationDetails>,
}

impl RestoreLocationRows {
    pub fn detail(&self, entry_id: &str) -> Option<&Result<RestoreLocationDetail, String>> {
        match self.details.as_ref() {
            LocationDetails::Shared(detail) => Some(detail),
            LocationDetails::Legacy(details) => details.get(entry_id),
        }
    }

    pub fn records_backup_retention(&self) -> Result<bool, String> {
        if self.rows.is_empty() {
            return Ok(false);
        }
        if let LocationDetails::Shared(detail) = self.details.as_ref() {
            return detail
                .as_ref()
                .map(|detail| detail.keep_backup)
                .map_err(Clone::clone);
        }
        for row in &self.rows {
            let detail = self
                .detail(&row.entry_id)
                .ok_or("restore retention consent unavailable")?;
            if !detail.as_ref().map_err(Clone::clone)?.keep_backup {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Only finished runs can reuse a previous read. Hold the lock through the
/// database snapshot (and through writes of location metadata) so an older
/// reader cannot repopulate the cache after an update has invalidated it.
#[derive(Default)]
pub(super) struct LocationCache(std::sync::Mutex<BTreeMap<[u8; 16], Arc<LocationDetails>>>);

impl LocationCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 16], Arc<LocationDetails>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl EngramStore {
    pub(super) fn with_restore_location_change<T>(
        &self,
        restore_id: [u8; 16],
        change: impl FnOnce(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, EngramStoreError> {
        let mut cached = self.restore_locations.lock();
        let result = self.with_conn_fenced(change)?;
        cached.remove(&restore_id);
        Ok(result)
    }

    /// Bind the finalized consented plan once, after preparation and before
    /// any Installing intent. Preparation's metadata has no consented plan yet.
    pub fn finalize_restore_plan(
        &self,
        restore_id: [u8; 16],
        detail: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_restore_location_change(restore_id, |conn| {
            let changed = conn.execute(
                "UPDATE restore_run_details SET detail_blob=?2,plan_recorded=1
                 WHERE restore_id=?1 AND plan_recorded=0
                 AND EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1)
                 AND NOT EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1 AND state!='prepared')",
                params![restore_id,detail],
            )?;
            if changed != 1 {
                return Err(store_conflict("restore plan already finalized or installation started"));
            }
            Ok(())
        })
    }

    /// Record an entry's restore state. The caller owns transition ordering;
    /// the table owns durability.
    pub fn put_restore_state(&self, row: &RestoreRow) -> Result<(), EngramStoreError> {
        self.with_restore_location_change(row.restore_id, |conn| {
            conn.execute(
                "INSERT INTO restore_journal (restore_id, entry_id, state, detail_blob, updated_at)
                 VALUES (?1, ?2, ?3, ?4, unixepoch())
                 ON CONFLICT(restore_id, entry_id) DO UPDATE SET
                   state = excluded.state,
                   detail_blob = excluded.detail_blob,
                   updated_at = excluded.updated_at",
                params![row.restore_id, row.entry_id, row.state, row.detail_blob],
            )?;
            Ok(())
        })
    }

    /// Fetch current states even on a cache hit. Recovery must use the full
    /// journal reader; none of the rows returned here can be written back.
    pub fn restore_location_rows(
        &self,
        restore_id: [u8; 16],
    ) -> Result<RestoreLocationRows, EngramStoreError> {
        let mut cached = self.restore_locations.lock();
        self.inner.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let rows = {
                let mut stmt = tx.prepare(
                    "SELECT entry_id, state FROM restore_journal WHERE restore_id=?1 ORDER BY entry_id",
                )?;
                let rows = stmt.query_map([restore_id], |r| {
                    Ok(RestoreRow { restore_id, entry_id: r.get(0)?, state: r.get(1)?, detail_blob: None })
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let finished = !rows.is_empty() && rows.iter().all(|row| {
                matches!(row.state.as_str(), "committed" | "rolled_back")
            });
            let details = if rows.is_empty() {
                Arc::new(LocationDetails::Legacy(BTreeMap::new()))
            } else if let Some(details) = cached.get(&restore_id).filter(|_| finished) {
                Arc::clone(details)
            } else {
                Arc::new(read_locations(&tx, restore_id)?)
            };
            tx.commit()?;
            if finished {
                cached.insert(restore_id, Arc::clone(&details));
            } else {
                cached.remove(&restore_id);
            }
            Ok(RestoreLocationRows { rows, details })
        }).map_err(Into::into)
    }

    /// All rows of a restore run — crash recovery reads this to decide
    /// what rolls back (Installed but not Committed).
    pub fn restore_rows(&self, restore_id: [u8; 16]) -> Result<Vec<RestoreRow>, EngramStoreError> {
        let (mut rows, detail) = self.restore_rows_shared(restore_id)?;
        if let Some(detail) = detail {
            for row in &mut rows {
                row.detail_blob = Some(detail.clone());
            }
        }
        Ok(rows)
    }

    /// Read progress and its shared metadata in one snapshot without expanding
    /// the run plan into every entry. Legacy runs return their original blobs.
    pub fn restore_rows_shared(
        &self,
        restore_id: [u8; 16],
    ) -> Result<(Vec<RestoreRow>, Option<Vec<u8>>), EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let detail: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT detail_blob FROM restore_run_details WHERE restore_id=?1",
                        params![restore_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                let mut stmt = tx.prepare(
                    "SELECT entry_id, state, detail_blob
                 FROM restore_journal WHERE restore_id = ?1 ORDER BY entry_id",
                )?;
                let rows = stmt
                    .query_map(params![restore_id], |r| {
                        Ok(RestoreRow {
                            restore_id,
                            entry_id: r.get(0)?,
                            state: r.get(1)?,
                            detail_blob: r.get(2)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                tx.commit()?;
                Ok((rows, detail))
            })
            .map_err(Into::into)
    }

    /// Restore runs whose durable states can require boot-time recovery.
    /// `committed` remains a candidate because that state is recorded before
    /// the parked originals are moved to retention or deleted. Recovery checks
    /// the filesystem to see whether that last step was interrupted.
    pub fn restore_recovery_candidates(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT restore_id FROM restore_journal
                     WHERE state IN ('installing','installed','validated_offline','committed')
                     ORDER BY restore_id",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        fixed_bytes(row.get::<_, Vec<u8>>(0)?, "invalid restore id")
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .map_err(Into::into)
    }

    /// Every restore run in the journal, one summary per `restore_id`, ordered
    /// by `restore_id`.
    pub fn restore_run_summaries(&self) -> Result<Vec<RestoreRunSummary>, EngramStoreError> {
        let mut cached = self.restore_locations.lock();
        self.inner
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT restore_id, state, MAX(updated_at), MAX(expiry_seen_at)
                     FROM restore_journal
                     GROUP BY restore_id, state ORDER BY restore_id",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            fixed_bytes(row.get::<_, Vec<u8>>(0)?, "invalid restore id")?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, Option<i64>>(3)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut summaries: Vec<RestoreRunSummary> = Vec::new();
                for (restore_id, state, updated_at, expiry_seen_at) in rows {
                    match summaries.last_mut() {
                        Some(last) if last.restore_id == restore_id => {
                            last.states.insert(state);
                            last.last_updated_at = last.last_updated_at.max(updated_at);
                            last.expiry_seen_at = last.expiry_seen_at.max(expiry_seen_at);
                        }
                        _ => summaries.push(RestoreRunSummary {
                            restore_id,
                            states: std::collections::BTreeSet::from([state]),
                            last_updated_at: updated_at,
                            expiry_seen_at,
                        }),
                    }
                }
                cached.retain(|id, _| {
                    summaries
                        .binary_search_by_key(id, |summary| summary.restore_id)
                        .is_ok()
                });
                Ok(summaries)
            })
            .map_err(Into::into)
    }

    /// Record the first retention sweep that found the originals expired, or
    /// forget it with `None`. A later sweep must agree before deleting them
    /// because the clock can be wrong during a single sweep.
    pub fn set_restore_expiry_seen(
        &self,
        restore_id: [u8; 16],
        seen_at: Option<i64>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE restore_journal SET expiry_seen_at=?2 WHERE restore_id=?1",
                params![restore_id, seen_at],
            )?;
            Ok(())
        })
    }

    /// Delete every journal row of one restore run. The caller decides the run
    /// is finished and past retention; this only removes the rows.
    pub fn delete_restore_run(&self, restore_id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_restore_location_change(restore_id, |conn| {
            conn.execute(
                "DELETE FROM restore_journal WHERE restore_id = ?1",
                params![restore_id],
            )?;
            conn.execute(
                "DELETE FROM restore_run_details WHERE restore_id = ?1",
                params![restore_id],
            )?;
            Ok(())
        })
    }
}

fn read_locations(
    conn: &rusqlite::Connection,
    restore_id: [u8; 16],
) -> Result<LocationDetails, rusqlite::Error> {
    let decode = |bytes: Vec<u8>| serde_json::from_slice(&bytes).map_err(|error| error.to_string());
    let shared = conn
        .query_row(
            "SELECT detail_blob FROM restore_run_details WHERE restore_id=?1",
            [restore_id],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    if let Some(bytes) = shared {
        return Ok(LocationDetails::Shared(decode(bytes)));
    }
    let mut stmt = conn.prepare(
        "SELECT entry_id, detail_blob FROM restore_journal WHERE restore_id=?1 AND detail_blob IS NOT NULL",
    )?;
    let rows = stmt.query_map([restore_id], |r| Ok((r.get(0)?, decode(r.get(1)?))))?;
    Ok(LocationDetails::Legacy(rows.collect::<Result<_, _>>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_locations_keep_no_plan_for_a_hundred_thousand_files() {
        #[derive(serde::Deserialize, serde::Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Action {
            Add,
            Replace,
        }

        // The store does not depend on the core's client types. Use the same
        // JSON fields as the restore planner for this large journal fixture.
        #[derive(serde::Deserialize, serde::Serialize)]
        struct Change {
            entry_id: String,
            path: String,
            action: Action,
            bytes: u64,
            target_fingerprint: Option<[u8; 32]>,
        }

        #[derive(serde::Deserialize, serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct JournalFixture {
            paths: Option<Vec<String>>,
            target_root: PathBuf,
            keep_backup: bool,
            consented_plan: Vec<Change>,
            scratch_dirs: BTreeMap<String, PathBuf>,
        }

        let (_dir, store) = super::super::tests::store();
        let id = [1; 16];
        let entry = "configs/tree";
        let details = JournalFixture {
            paths: None,
            target_root: "destination".into(),
            keep_backup: true,
            consented_plan: (0..100_000)
                .map(|index| Change {
                    entry_id: entry.into(),
                    path: format!("file-{index:05}.bin"),
                    action: Action::Replace,
                    bytes: 4096,
                    target_fingerprint: Some([42; 32]),
                })
                .collect(),
            scratch_dirs: [(entry.into(), PathBuf::from("scratch"))].into(),
        };
        let blob = serde_json::to_vec(&details).unwrap();
        store
            .record_restore_progress(id, entry, "prepared", || Ok(blob.clone()))
            .unwrap();
        let active = store.restore_location_rows(id).unwrap();
        assert!(store.restore_locations.lock().is_empty());
        store
            .record_restore_progress(id, entry, "committed", || unreachable!())
            .unwrap();

        let (rows, raw) = store.restore_rows_shared(id).unwrap();
        assert_eq!(rows.len(), 1);
        let raw = raw.unwrap();
        let full: JournalFixture = serde_json::from_slice(&raw).unwrap();
        assert_eq!(full.consented_plan.len(), 100_000);
        let plan_heap = full.consented_plan.capacity() * std::mem::size_of::<Change>()
            + full
                .consented_plan
                .iter()
                .map(|change| change.path.capacity() + change.entry_id.capacity())
                .sum::<usize>();
        println!(
            "full journal: {} blob bytes, {plan_heap} bytes of plan storage",
            raw.len()
        );

        let cold = store.restore_location_rows(id).unwrap();
        let warm = store.restore_location_rows(id).unwrap();
        assert!(!Arc::ptr_eq(&active.details, &cold.details));
        assert!(Arc::ptr_eq(&cold.details, &warm.details));
        assert_eq!(warm.rows[0].state, "committed");
        assert_eq!(warm.records_backup_retention(), Ok(true));
        let detail = warm.detail(entry).unwrap().as_ref().unwrap();
        assert_eq!(detail.scratch_dirs[entry], std::path::Path::new("scratch"));
        store.delete_restore_run(id).unwrap();
        assert!(store.restore_locations.lock().is_empty());
    }

    #[test]
    fn restore_locations_refresh_when_legacy_metadata_changes() {
        let (_dir, store) = super::super::tests::store();
        let id = [2; 16];
        let entry = "configs/tree";
        let row = RestoreRow {
            restore_id: id,
            entry_id: entry.into(),
            state: "committed".into(),
            detail_blob: Some(br#"{"targetRoot":"old","keepBackup":true}"#.to_vec()),
        };
        store.put_restore_state(&row).unwrap();
        assert_eq!(
            store
                .restore_location_rows(id)
                .unwrap()
                .records_backup_retention(),
            Ok(true)
        );
        store
            .record_restore_progress(id, entry, "rolled_back", || {
                Ok(br#"{"targetRoot":"new","keepBackup":false}"#.to_vec())
            })
            .unwrap();
        let refreshed = store.restore_location_rows(id).unwrap();
        assert_eq!(refreshed.rows[0].state, "rolled_back");
        assert_eq!(refreshed.records_backup_retention(), Ok(false));
        assert_eq!(
            refreshed
                .detail(entry)
                .unwrap()
                .as_ref()
                .unwrap()
                .target_root,
            std::path::Path::new("new")
        );
    }
}
