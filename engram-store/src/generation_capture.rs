use super::{
    decode_generation, invalid_fold_data, sql_u64, ChunkPolicy, EngramStore, EngramStoreError,
    GenerationCaptureSkip, GenerationClosureAccounting, GenerationReservation, GenerationRow,
    Migration, GENERATION_COLUMNS,
};
use rusqlite::{params, OptionalExtension};

impl EngramStore {
    /// A newer partial or staged backup does not undo an uploaded full one.
    pub fn has_published_full_backup(&self) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM generations WHERE published=1 AND full_backup=1)",
                    [],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }
}

/// How the capture that produced a generation was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationTrigger {
    Scheduled,
    Manual,
}

impl GenerationTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }

    pub(super) fn parse(value: &str) -> rusqlite::Result<Self> {
        match value {
            "scheduled" => Ok(Self::Scheduled),
            "manual" => Ok(Self::Manual),
            _ => Err(invalid_fold_data("unknown generation trigger")),
        }
    }
}

/// Rows written before this column count as full. An older binary ignores the
/// column, so what it writes afterwards counts as full too.
pub(super) const SCOPE_MIGRATION: Migration = Migration {
    version: 82,
    statements: "ALTER TABLE generations ADD COLUMN full_backup INTEGER NOT NULL DEFAULT 1 CHECK(full_backup IN (0,1));",
};

/// How much of this computer the capture behind a generation covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationScope {
    /// Every module and every listed project folder, as the nightly backup
    /// takes them.
    Full,
    /// One project or one named module. Anything else in the generation was
    /// carried from an earlier one, so it says nothing about the state of the
    /// rest of this computer.
    Partial,
}

/// When a full backup was captured, and how much it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullBackupSize {
    pub captured_unix: u64,
    pub new_bytes: u64,
}

impl EngramStore {
    /// The newest full backups, latest first, published or not. If some entries
    /// can wait for disk space, the estimate counts only the other entries.
    pub fn recent_full_backup_sizes(
        &self,
        limit: u32,
        waiting_entries: &std::collections::BTreeSet<&str>,
    ) -> Result<Vec<FullBackupSize>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                // Rows from before new bytes were counted only have the size
                // of the whole staging directory, which is the same thing.
                conn.prepare_cached(
                    "SELECT created_at, COALESCE(new_bytes, staged_bytes), generation_entry_new_json
                     FROM generations
                     WHERE full_backup=1 ORDER BY device_seq DESC LIMIT ?1",
                )?
                .query_map([limit], |row| {
                    let new_bytes = if waiting_entries.is_empty() {
                        row.get::<_, i64>(1)?.max(0) as u64
                    } else {
                        // Old totals and shared index pieces cannot be split by
                        // entry. The disk reserve still covers those estimates.
                        row.get::<_, Option<Vec<u8>>>(2)?
                            .and_then(|bytes| super::decode_generation_entry_new(bytes).ok())
                            .into_iter()
                            .flatten()
                            .filter(|(id, _)| id != "(index pieces)" && !waiting_entries.contains(id.as_str()))
                            .map(|(_, entry)| entry.new_bytes)
                            .fold(0, u64::saturating_add)
                    };
                    Ok(FullBackupSize {
                        captured_unix: row.get::<_, i64>(0)?.max(0) as u64,
                        new_bytes,
                    })
                })?
                .collect()
            })
            .map_err(Into::into)
    }

    /// Unix seconds of the newest full backup that is of use to an account whose
    /// backup key is at `key_epoch` (0 = never). A backup that still waits under
    /// an older key can never upload, so it doesn't count as made.
    pub fn latest_usable_full_capture_unix(&self, key_epoch: u32) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT created_at FROM generations
                     WHERE full_backup=1 AND (published=1 OR key_epoch>=?1)
                     ORDER BY device_seq DESC LIMIT 1",
                    [key_epoch],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
            })
            .map(|unix| unix.unwrap_or(0).max(0) as u64)
            .map_err(Into::into)
    }

    /// Record a completed full generation when its capture trigger is unknown.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_full(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
        capture_skips: &[GenerationCaptureSkip],
        closure_accounting: Option<&GenerationClosureAccounting>,
    ) -> Result<u64, EngramStoreError> {
        self.record_generation_with_trigger(
            reservation,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            capture_skips,
            closure_accounting,
            None,
            GenerationScope::Full,
        )
    }

    /// Commit the generation, its capture trigger, and the measurements from
    /// its sealed manifest together, so a crash cannot leave partial accounting.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_with_trigger(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
        capture_skips: &[GenerationCaptureSkip],
        closure_accounting: Option<&GenerationClosureAccounting>,
        trigger: Option<GenerationTrigger>,
        scope: GenerationScope,
    ) -> Result<u64, EngramStoreError> {
        self.record_generation_with_sources(
            reservation,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            capture_skips,
            closure_accounting,
            trigger,
            scope,
            None,
        )
    }

    /// A capture that reused another backup must keep its exact reservation
    /// sources across restart, including before the first upload attempt.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_with_sources(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
        capture_skips: &[GenerationCaptureSkip],
        closure_accounting: Option<&GenerationClosureAccounting>,
        trigger: Option<GenerationTrigger>,
        scope: GenerationScope,
        sources: Option<&[u8]>,
    ) -> Result<u64, EngramStoreError> {
        let device_seq = reservation.device_seq;
        let capture_skips_json = serde_json::to_vec(capture_skips).map_err(|error| {
            EngramStoreError::InvalidData(format!("serializing capture skips: {error}"))
        })?;
        let closure_entries_json = closure_accounting
            .map(|accounting| serde_json::to_vec(&accounting.entry_objects))
            .transpose()
            .map_err(|error| {
                EngramStoreError::InvalidData(format!("serializing entry references: {error}"))
            })?;
        let generation_closure_objects = closure_accounting
            .map(|accounting| sql_u64(accounting.objects))
            .transpose()?;
        let reused_objects = closure_accounting
            .map(|accounting| sql_u64(accounting.reused_objects))
            .transpose()?;
        let entry_new_json = closure_accounting
            .and_then(|accounting| accounting.entry_new.as_ref())
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| {
                EngramStoreError::InvalidData(format!(
                    "serializing entry fresh accounting: {error}"
                ))
            })?;
        let new_objects = closure_accounting
            .and_then(|accounting| {
                accounting.new_objects.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_objects).sum::<u64>())
                })
            })
            .map(sql_u64)
            .transpose()?;
        let new_bytes = closure_accounting
            .and_then(|accounting| {
                accounting.new_bytes.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_bytes).sum::<u64>())
                })
            })
            .map(sql_u64)
            .transpose()?;
        self.with_conn_fenced(|conn| {
            let seq = sql_u64(device_seq)?;
            let trigger = trigger.map(GenerationTrigger::as_str);
            // Name the newer columns only when they differ from their default.
            let mut columns = String::new();
            let mut value_slots = String::new();
            if trigger.is_some() {
                columns += ", trigger";
                value_slots += ", ?16";
            }
            if scope == GenerationScope::Partial {
                columns += ", full_backup";
                value_slots += ", 0";
            }
            let chunk_policy = chunk_policy.as_str();
            let entry_count = sql_u64(entry_count)?;
            let staged_bytes = sql_u64(staged_bytes)?;
            let mut row = params![seq, pub_id, commit_hash, manifest_object_id, key_epoch,
                chunk_policy, entry_count, staged_bytes, capture_skips_json,
                generation_closure_objects, closure_entries_json, reused_objects, new_objects,
                new_bytes, entry_new_json].to_vec();
            if trigger.is_some() {
                row.push(&trigger);
            }
            conn.execute(
                &format!(
                    "INSERT INTO generations
                     (device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                      entry_count, staged_bytes, published, created_at, capture_skips_json,
                      generation_closure_objects, generation_closure_entries_json, reused_objects,
                      new_objects, new_bytes, generation_entry_new_json{columns})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, unixepoch(), ?9, ?10, ?11, ?12, ?13, ?14, ?15{value_slots})"
                ),
                row.as_slice(),
            )?;
            if let Some(sources) = sources {
                conn.execute(
                    "INSERT INTO publication_sources(pub_id,sources_json) VALUES(?1,?2)",
                    params![pub_id, sources],
                )?;
            }
            if scope == GenerationScope::Partial {
                // Only a full capture reads every module's catalog, so only one
                // can prove a rejected catalog was repaired. Move an active
                // rejection along with this generation, before the watermark
                // advances, or the generation would read as that proof.
                conn.execute(
                    "UPDATE descriptor_rejection_latch SET rejected_generation=?1
                      WHERE id=1 AND COALESCE(rejected_generation,0) >=
                          (SELECT captured_through FROM generation_seq_watermark WHERE id=1)",
                    params![seq],
                )?;
            }
            conn.execute("UPDATE generation_seq_watermark SET captured_through=MAX(captured_through,?1) WHERE id=1", params![seq])?;
            Ok(device_seq)
        })
    }

    /// Read one generation and its capture trigger in one lookup. A row
    /// written by an older daemon has no trigger.
    pub fn generation_with_trigger(
        &self,
        seq: u64,
    ) -> Result<Option<(GenerationRow, Option<GenerationTrigger>)>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    &format!(
                        "SELECT {GENERATION_COLUMNS}, trigger FROM generations WHERE device_seq=?1"
                    ),
                    params![sql_u64(seq)?],
                    |row| {
                        let trigger = row
                            .get::<_, Option<String>>(20)?
                            .as_deref()
                            .map(GenerationTrigger::parse)
                            .transpose()?;
                        Ok((decode_generation(row)?, trigger))
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{descriptor_at, store, store_dir},
        MIGRATIONS,
    };

    fn capture(store: &EngramStore, byte: u8, scope: GenerationScope, created_at: u64) -> u64 {
        let seq = store
            .record_generation_with_trigger(
                store.reserve_generation().unwrap(),
                [byte; 16],
                [byte; 32],
                [byte; 16],
                0,
                ChunkPolicy::ContentDefined,
                1,
                50,
                &[],
                None,
                Some(GenerationTrigger::Manual),
                scope,
            )
            .unwrap();
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE generations SET created_at=?1 WHERE device_seq=?2",
                    params![sql_u64(created_at)?, sql_u64(seq)?],
                )
            })
            .unwrap();
        seq
    }

    fn published_at(store: &EngramStore, seq: u64, at: u64) {
        store.complete_publication(seq, 0, 0, seq, [1; 16]).unwrap();
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE generations SET published_at=?1 WHERE device_seq=?2",
                    params![sql_u64(at)?, sql_u64(seq)?],
                )
            })
            .unwrap();
    }

    #[test]
    fn schedule_and_freshness_use_the_newest_full_backup() {
        let (_dir, store) = store();
        assert_eq!(store.latest_full_capture_unix().unwrap(), 0);
        capture(&store, 1, GenerationScope::Partial, 50);
        published_at(&store, 1, 60);
        assert_eq!(store.latest_full_capture_unix().unwrap(), 0);
        assert_eq!(store.generation_stats().unwrap().last_publish_unix, None);
        assert_eq!(store.newest_full_generation().unwrap(), None);

        capture(&store, 2, GenerationScope::Full, 100);
        published_at(&store, 2, 110);
        capture(&store, 3, GenerationScope::Partial, 200);
        published_at(&store, 3, 210);
        assert_eq!(store.latest_full_capture_unix().unwrap(), 100);
        let stats = store.generation_stats().unwrap();
        assert_eq!(stats.last_publish_unix, Some(110));
        assert_eq!(
            stats.last_published,
            Some(3),
            "the cloud head is the newest generation of either kind"
        );
        let full = store.newest_full_generation().unwrap().unwrap();
        assert!(full.full_backup && full.device_seq == 2);
        assert!(!store.generation(Some(3)).unwrap().unwrap().full_backup);
    }

    #[test]
    fn a_partial_backup_settles_neither_a_rejection_nor_a_failure_streak() {
        let (_dir, store) = store();
        let active = || {
            store
                .descriptor_rejection_status()
                .unwrap()
                .unwrap()
                .active()
        };
        let streak = || {
            store
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures
        };
        store
            .record_descriptor_rejection(&[("broken".into(), "bad json".into())])
            .unwrap();
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                None,
                None,
                None,
                crate::CaptureCaller::Scheduler,
            )
            .unwrap();
        for byte in 1..=2 {
            let seq = capture(&store, byte, GenerationScope::Partial, 10);
            published_at(&store, seq, 10);
            assert!(active(), "partial backup {seq} read no other catalog");
            assert_eq!(streak(), 1);
        }
        let seq = capture(&store, 3, GenerationScope::Full, 20);
        assert!(!active());
        published_at(&store, seq, 20);
        assert_eq!(streak(), 0);
        // A rejection that was already settled stays settled.
        capture(&store, 4, GenerationScope::Partial, 30);
        assert!(!active());
    }

    #[test]
    fn older_rows_count_as_full_and_an_older_reader_still_works() {
        let dir = store_dir();
        let descriptor = descriptor_at(&dir);
        let previous_chain = &MIGRATIONS[..MIGRATIONS
            .iter()
            .position(|m| m.version == SCOPE_MIGRATION.version)
            .unwrap()];
        // The columns and values an older binary inserts and reads.
        let insert = |store: &EngramStore, byte: u8| {
            store
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "INSERT INTO generations (pub_id,commit_hash,manifest_object_id,key_epoch,
                         chunk_policy,entry_count,staged_bytes,published,created_at,trigger)
                         VALUES (?1,?2,?1,0,'cdc',1,50,0,?3,'manual')",
                        params![[byte; 16], [byte; 32], i64::from(byte)],
                    )
                })
                .unwrap();
        };
        let old = EngramStore::open_with_chain(&descriptor, previous_chain).unwrap();
        insert(&old, 1);
        drop(old);

        let current = EngramStore::open(&descriptor).unwrap();
        assert!(current.generation(Some(1)).unwrap().unwrap().full_backup);
        // The raw insert took number 1 without reserving it.
        current.reserve_generation().unwrap();
        assert_eq!(capture(&current, 2, GenerationScope::Partial, 2), 2);
        assert_eq!(current.latest_full_capture_unix().unwrap(), 1);
        let head = current.schema_head().unwrap();
        drop(current);

        let old = EngramStore::open_with_chain(&descriptor, previous_chain).unwrap();
        assert_eq!(old.schema_head().unwrap(), head, "opening never downgrades");
        let rows: Vec<(i64, i64, String)> = old
            .inner
            .with_conn(|conn| {
                conn.prepare("SELECT device_seq,created_at,trigger FROM generations ORDER BY 1")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect()
            })
            .unwrap();
        assert_eq!(rows, [(1, 1, "manual".into()), (2, 2, "manual".into())]);
        insert(&old, 3);
        drop(old);

        let current = EngramStore::open(&descriptor).unwrap();
        assert!(
            current.generation(Some(3)).unwrap().unwrap().full_backup,
            "an older binary cannot mark what it captured"
        );
        assert!(!current.generation(Some(2)).unwrap().unwrap().full_backup);
        drop(current);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
