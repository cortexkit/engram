use super::{
    fixed_bytes, get_optional_unsigned, get_unsigned, invalid_fold_data, sql_u64, store_conflict,
    EngramStore, EngramStoreError, Migration,
};
use rusqlite::{params, Connection, OptionalExtension, Row};

mod history;
pub use history::*;

#[cfg(test)]
mod tests;

pub(super) const MIGRATION: Migration = Migration {
    version: 77,
    statements: include_str!("backup_app.sql"),
};

pub(super) const DELETE_RESTORE_POINTS_MIGRATION: Migration = Migration {
    version: 78,
    statements: "
        ALTER TABLE request_keys ADD COLUMN pending BLOB;
        CREATE TABLE deleted_restore_points (
            account_id BLOB NOT NULL CHECK(length(account_id) = 16),
            device BLOB NOT NULL CHECK(length(device) = 16),
            rank INTEGER NOT NULL CHECK(rank > 0),
            manifest_id BLOB NOT NULL CHECK(length(manifest_id) = 16),
            PRIMARY KEY (account_id, device, rank, manifest_id)
        ) STRICT, WITHOUT ROWID;
    ",
};

// A cloud backup wipe resets generation ranks and removes the cloud usage
// those samples measured. It does not change the enrolled account.
pub(super) const BACKUP_WIPE_TABLES: [&str; 3] = [
    "backup_run_history",
    "backup_usage_samples",
    "deleted_restore_points",
];

const TABLES: [&str; 7] = [
    "backup_usage_samples",
    "request_keys",
    "backup_jobs",
    "backup_run_history",
    "backup_pause",
    "recovery_code_record",
    "deleted_restore_points",
];
const DAY_MS: i64 = 86_400_000;
pub const MAX_BACKUP_PAUSE_MS: u64 = 30 * DAY_MS as u64;
const USAGE_DAYS: i64 = 90;
const KEY_JOB_TTL_MS: i64 = 7 * DAY_MS;
const REQUEST_KEY_CAP: u32 = 1_000;
const JOB_CAP: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupUsageSample {
    pub read_at_ms: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRequestAnswer {
    pub params_hash: [u8; 32],
    /// Opaque serialized answer, including refusals. The caller must not store secrets here.
    pub answer: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRequestPending {
    pub params_hash: [u8; 32],
    /// Opaque journal containing the exact signed wire and the answer to return on success.
    pub journal: Vec<u8>,
}

pub enum BackupRequestUpdate<'a> {
    Pending(&'a [u8]),
    Answer(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupJobKind {
    Restore,
    Export,
}

impl BackupJobKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Restore => "restore",
            Self::Export => "export",
        }
    }

    fn parse(value: &str) -> rusqlite::Result<Self> {
        match value {
            "restore" => Ok(Self::Restore),
            "export" => Ok(Self::Export),
            _ => Err(invalid_fold_data("unknown backup job kind")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupJob {
    pub job_id: [u8; 16],
    pub kind: BackupJobKind,
    pub started_at_ms: u64,
    /// Opaque job state; the caller owns its encoding and must not store secrets here.
    pub status: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupPause {
    pub started_at_ms: u64,
    pub until_at_ms: Option<u64>,
}

/// A transaction bound to one account. Use it to commit a job or pause change
/// with the request key that records its answer. An enrollment-scoped store
/// rejects the transaction if unenrollment has invalidated that scope.
pub struct BackupAppWrite<'a> {
    conn: &'a Connection,
    account_id: [u8; 16],
}

impl EngramStore {
    /// Prune operational state from every account other than the one the
    /// keystore just adopted. Unenrollment also clears these tables.
    pub fn prune_backup_app_accounts(&self, account_id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.prune_backup_app_accounts_preserving_setup(account_id, None)
    }

    /// Setup request keys are scoped to a computer, not to an old account.
    pub fn prune_backup_app_accounts_preserving_setup(
        &self,
        account_id: [u8; 16],
        setup_scope: Option<[u8; 16]>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            for table in TABLES {
                if table == "request_keys" {
                    conn.execute(
                        "DELETE FROM request_keys WHERE account_id != ?1 AND account_id IS NOT ?2",
                        params![account_id, setup_scope],
                    )?;
                    continue;
                }
                conn.execute(
                    &format!("DELETE FROM {table} WHERE account_id != ?1"),
                    params![account_id],
                )?;
            }
            Ok(())
        })
    }

    /// Commit all changes made by `write` together, or roll them back if it
    /// returns an error. Do no network I/O or reentrant store calls inside it.
    pub fn with_backup_app_write<T>(
        &self,
        account_id: [u8; 16],
        write: impl FnOnce(&BackupAppWrite<'_>) -> Result<T, EngramStoreError>,
    ) -> Result<T, EngramStoreError> {
        let mut caller_error = None;
        let result =
            self.with_conn_fenced(|conn| match write(&BackupAppWrite { conn, account_id }) {
                Ok(value) => Ok(value),
                Err(EngramStoreError::Db(error)) => Err(error),
                Err(error) => {
                    caller_error = Some(error);
                    Err(store_conflict("backup_app_write_aborted"))
                }
            });
        caller_error.map_or(result, Err)
    }

    /// At most 90 UTC days of samples through `now_ms`, in ascending day order.
    pub fn backup_usage_samples(
        &self,
        account_id: [u8; 16],
        now_ms: u64,
    ) -> Result<Vec<BackupUsageSample>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let day = sql_u64(now_ms)? / DAY_MS;
                let mut query = conn.prepare(
                    "SELECT read_at_ms, used_bytes FROM backup_usage_samples
                 WHERE account_id=?1 AND utc_day BETWEEN ?2 AND ?3 AND read_at_ms<=?4
                 ORDER BY utc_day",
                )?;
                let samples = query
                    .query_map(
                        params![account_id, day - USAGE_DAYS + 1, day, sql_u64(now_ms)?],
                        |row| {
                            Ok(BackupUsageSample {
                                read_at_ms: get_unsigned(row, 0)?,
                                used_bytes: get_unsigned(row, 1)?,
                            })
                        },
                    )?
                    .collect::<rusqlite::Result<_>>()?;
                Ok(samples)
            })
            .map_err(Into::into)
    }

    /// The unexpired recorded answer, if any, for exactly this operation and key.
    pub fn backup_request_answer(
        &self,
        account_id: [u8; 16],
        operation: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<BackupRequestAnswer>, EngramStoreError> {
        self.inner
            .with_conn(|conn| request_answer(conn, account_id, operation, key, now_ms))
            .map_err(Into::into)
    }

    pub fn backup_request_pending(
        &self,
        account_id: [u8; 16],
        operation: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<BackupRequestPending>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT params_hash, pending FROM request_keys
                 WHERE account_id=?1 AND operation=?2 AND request_key=?3
                   AND created_at_ms>?4 AND pending IS NOT NULL",
                    params![
                        account_id,
                        operation,
                        key,
                        sql_u64(now_ms)? - KEY_JOB_TTL_MS
                    ],
                    |row| {
                        Ok(BackupRequestPending {
                            params_hash: fixed_bytes(
                                row.get(0)?,
                                "invalid request parameter hash",
                            )?,
                            journal: row.get(1)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    /// Recover the one setup attempt, even if its ordinary replay window
    /// elapsed while this computer was off and the ceremony still needs cleanup.
    pub fn pending_backup_join_request(
        &self,
        setup_scope: [u8; 16],
    ) -> Result<Option<BackupRequestPending>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.query_row(
                "SELECT params_hash, pending FROM request_keys
                 WHERE account_id=?1 AND operation='engram.backup_join' AND pending IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
                [setup_scope],
                |row| {
                    Ok(BackupRequestPending {
                        params_hash: fixed_bytes(row.get(0)?, "invalid request parameter hash")?,
                        journal: row.get(1)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn restore_point_marked_deleted(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        rank: u64,
        manifest: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deleted_restore_points
                 WHERE account_id=?1 AND device=?2 AND rank=?3 AND manifest_id=?4)",
                    params![account, device, sql_u64(rank)?, manifest],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }

    pub fn backup_job(
        &self,
        account_id: [u8; 16],
        job_id: [u8; 16],
        now_ms: u64,
    ) -> Result<Option<BackupJob>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT job_id, kind, started_at_ms, status FROM backup_jobs
             WHERE account_id=?1 AND job_id=?2 AND started_at_ms>?3",
                    params![account_id, job_id, sql_u64(now_ms)? - KEY_JOB_TTL_MS],
                    decode_job,
                )
                .optional()
            })
            .map_err(Into::into)
    }

    /// Unexpired jobs, newest first.
    /// Leaves out a job this build can't read, such as one of a kind that
    /// only a newer build knows. Its row stays as it is.
    pub fn backup_jobs(
        &self,
        account_id: [u8; 16],
        now_ms: u64,
    ) -> Result<Vec<BackupJob>, EngramStoreError> {
        self.backup_jobs_started_after(account_id, sql_u64(now_ms)? - KEY_JOB_TTL_MS)
    }

    /// Startup must reconcile unfinished jobs even if the computer was off for
    /// longer than the reply window. The table is already capped at 20 jobs.
    pub fn backup_jobs_for_recovery(
        &self,
        account_id: [u8; 16],
    ) -> Result<Vec<BackupJob>, EngramStoreError> {
        self.backup_jobs_started_after(account_id, -1)
    }

    fn backup_jobs_started_after(
        &self,
        account_id: [u8; 16],
        cutoff: i64,
    ) -> Result<Vec<BackupJob>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut query = conn.prepare(
                    "SELECT job_id, kind, started_at_ms, status FROM backup_jobs
                 WHERE account_id=?1 AND started_at_ms>?2 ORDER BY started_at_ms DESC, id DESC",
                )?;
                let jobs = query
                    .query_map(params![account_id, cutoff], |row| {
                        Ok(decode_job(row)
                                .inspect_err(|error| {
                                    {
    // The app lists jobs often, and an unreadable one stays unreadable.
    static LIMIT: crate::LogLimit = crate::LogLimit::new();
    if LIMIT.allow() {
        tracing::warn!(
            error = %error,
            "left out a restore or export record that could not be read"
        );
    }
}
                                })
                                .ok())
                    })?
                    .filter_map(Result::transpose)
                    .collect::<rusqlite::Result<_>>()?;
                Ok(jobs)
            })
            .map_err(Into::into)
    }

    pub fn backup_pause(
        &self,
        account_id: [u8; 16],
        now_ms: u64,
    ) -> Result<Option<BackupPause>, EngramStoreError> {
        let now = sql_u64(now_ms)?;
        let latest = now.saturating_add(MAX_BACKUP_PAUSE_MS as i64);
        // A backwards clock correction can leave a timed pause's start in the
        // future. It still holds while its end is within 30 days and its length
        // is positive and at most 30 days; a start after now does not hide it.
        let read = |conn: &Connection| {
            conn.query_row(
                "SELECT started_at_ms, until_at_ms FROM backup_pause
                 WHERE account_id=?1 AND (until_at_ms IS NULL OR
                    (until_at_ms>?2 AND until_at_ms<=?3 AND until_at_ms>started_at_ms
                     AND until_at_ms-started_at_ms<=?4))",
                params![account_id, now, latest, MAX_BACKUP_PAUSE_MS as i64],
                |row| {
                    Ok(BackupPause {
                        started_at_ms: get_unsigned(row, 0)?,
                        until_at_ms: get_optional_unsigned(row, 1)?,
                    })
                },
            )
            .optional()
        };
        let pause = self.inner.with_conn(read)?;
        let Some(future) =
            pause.filter(|pause| pause.until_at_ms.is_none() && pause.started_at_ms > now_ms)
        else {
            return Ok(pause);
        };
        // An open-ended pause is still intentional. Start counting its age
        // at the first look, without replacing a pause changed in the meantime.
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE backup_pause SET started_at_ms=?2
                 WHERE account_id=?1 AND until_at_ms IS NULL AND started_at_ms=?3",
                params![account_id, now, sql_u64(future.started_at_ms)?],
            )?;
            read(conn)
        })
    }

    /// The local timestamp only, never any recovery-code material.
    pub fn recovery_code_set_at(
        &self,
        account_id: [u8; 16],
    ) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT set_at_ms FROM recovery_code_record WHERE account_id=?1",
                    params![account_id],
                    |row| get_unsigned(row, 0),
                )
                .optional()
            })
            .map_err(Into::into)
    }
}

fn decode_job(row: &Row<'_>) -> rusqlite::Result<BackupJob> {
    Ok(BackupJob {
        job_id: fixed_bytes(row.get(0)?, "invalid backup job id")?,
        kind: BackupJobKind::parse(&row.get::<_, String>(1)?)?,
        started_at_ms: get_unsigned(row, 2)?,
        status: row.get(3)?,
    })
}

fn request_answer(
    conn: &Connection,
    account_id: [u8; 16],
    operation: &str,
    key: &str,
    now_ms: u64,
) -> rusqlite::Result<Option<BackupRequestAnswer>> {
    conn.query_row(
        "SELECT params_hash, answer FROM request_keys
          WHERE account_id=?1 AND operation=?2 AND request_key=?3 AND created_at_ms>?4
            AND pending IS NULL",
        params![
            account_id,
            operation,
            key,
            sql_u64(now_ms)? - KEY_JOB_TTL_MS
        ],
        |row| {
            Ok(BackupRequestAnswer {
                params_hash: fixed_bytes(row.get(0)?, "invalid request parameter hash")?,
                answer: row.get(1)?,
            })
        },
    )
    .optional()
}

impl BackupAppWrite<'_> {
    pub fn record_project_file_source(
        &self,
        source: &crate::project_files::ProjectFileSource,
    ) -> Result<(), EngramStoreError> {
        crate::project_files::record_source(self.conn, source)
    }

    /// Keep just the last reading per UTC day. An older response arriving
    /// after a later one must not rewind the day's sample.
    pub fn record_usage_sample(&self, sample: BackupUsageSample) -> Result<(), EngramStoreError> {
        let at = sql_u64(sample.read_at_ms)?;
        let day = at / DAY_MS;
        self.conn.execute(
            "INSERT INTO backup_usage_samples(account_id, utc_day, read_at_ms, used_bytes)
             VALUES(?1, ?2, ?3, ?4) ON CONFLICT(account_id, utc_day) DO UPDATE SET
                 read_at_ms=excluded.read_at_ms, used_bytes=excluded.used_bytes
             WHERE excluded.read_at_ms>=backup_usage_samples.read_at_ms",
            params![self.account_id, day, at, sql_u64(sample.used_bytes)?],
        )?;
        self.conn.execute(
            "DELETE FROM backup_usage_samples WHERE account_id=?1 AND utc_day<?2",
            params![self.account_id, day - USAGE_DAYS + 1],
        )?;
        // A backwards clock step can leave both future and past UTC days in
        // the table. The rolling age window alone is not a physical row cap.
        self.conn.execute(
            "DELETE FROM backup_usage_samples WHERE account_id=?1 AND utc_day IN (
                 SELECT utc_day FROM backup_usage_samples WHERE account_id=?1
                 ORDER BY utc_day DESC LIMIT -1 OFFSET ?2
             )",
            params![self.account_id, USAGE_DAYS],
        )?;
        Ok(())
    }

    pub fn request_answer(
        &self,
        operation: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<BackupRequestAnswer>, EngramStoreError> {
        Ok(request_answer(
            self.conn,
            self.account_id,
            operation,
            key,
            now_ms,
        )?)
    }

    /// Record the first answer. A still-live binding is never overwritten.
    pub fn record_request_answer(
        &self,
        operation: &str,
        key: &str,
        answer: &BackupRequestAnswer,
        now_ms: u64,
    ) -> Result<(), EngramStoreError> {
        self.insert_request_key(operation, key, answer, None, now_ms)
    }

    pub fn record_request_pending(
        &self,
        operation: &str,
        key: &str,
        pending: &BackupRequestPending,
        now_ms: u64,
    ) -> Result<(), EngramStoreError> {
        let binding = BackupRequestAnswer {
            params_hash: pending.params_hash,
            answer: Vec::new(),
        };
        self.insert_request_key(operation, key, &binding, Some(&pending.journal), now_ms)
    }

    fn insert_request_key(
        &self,
        operation: &str,
        key: &str,
        answer: &BackupRequestAnswer,
        pending: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<(), EngramStoreError> {
        let now = sql_u64(now_ms)?;
        self.conn.execute(
            "DELETE FROM request_keys WHERE account_id=?1 AND created_at_ms<=?2",
            params![self.account_id, now - KEY_JOB_TTL_MS],
        )?;
        let changed = self.conn.execute(
            "INSERT INTO request_keys(account_id, operation, request_key, params_hash, answer, created_at_ms, pending)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(account_id, operation, request_key) DO NOTHING",
            params![self.account_id, operation, key, answer.params_hash, answer.answer, now, pending],
        )?;
        if changed != 1 {
            return Err(store_conflict("request_key_already_recorded").into());
        }
        self.conn.execute(
            "DELETE FROM request_keys WHERE id IN (
                 SELECT id FROM request_keys WHERE account_id=?1
                 ORDER BY created_at_ms DESC, id DESC LIMIT -1 OFFSET ?2
             )",
            params![self.account_id, REQUEST_KEY_CAP],
        )?;
        Ok(())
    }

    /// Compare against the live pending binding. Completion clears `pending`
    /// in the same transaction, so no replacement can overwrite a final answer.
    pub fn advance_request_pending(
        &self,
        operation: &str,
        key: &str,
        expected: &BackupRequestPending,
        update: BackupRequestUpdate<'_>,
        now_ms: u64,
    ) -> Result<(), EngramStoreError> {
        let (pending, answer) = match update {
            BackupRequestUpdate::Pending(journal) => (Some(journal), &[][..]),
            BackupRequestUpdate::Answer(answer) => (None, answer),
        };
        let changed = self.conn.execute(
            "UPDATE request_keys SET pending=?1, answer=?2
             WHERE account_id=?3 AND operation=?4 AND request_key=?5 AND params_hash=?6
                AND pending=?7 AND (created_at_ms>?8 OR operation='engram.backup_join')",
            params![
                pending,
                answer,
                self.account_id,
                operation,
                key,
                expected.params_hash,
                expected.journal,
                sql_u64(now_ms)? - KEY_JOB_TTL_MS
            ],
        )?;
        if changed != 1 {
            return Err(store_conflict("request_key_pending_changed").into());
        }
        Ok(())
    }

    pub fn mark_restore_point_deleted(
        &self,
        device: [u8; 16],
        rank: u64,
        manifest: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.conn.execute(
            "INSERT INTO deleted_restore_points (account_id, device, rank, manifest_id)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![self.account_id, device, sql_u64(rank)?, manifest],
        )?;
        Ok(())
    }

    /// Insert a new job. Update progress with `update_job_status`, never by
    /// reinserting jobs that may have expired or been removed.
    pub fn insert_job(&self, job: &BackupJob, now_ms: u64) -> Result<(), EngramStoreError> {
        let expires_at = sql_u64(now_ms)? - KEY_JOB_TTL_MS;
        let started_at = sql_u64(job.started_at_ms)?;
        if started_at <= expires_at {
            return Err(store_conflict("backup_job_expired").into());
        }
        self.conn.execute(
            "DELETE FROM backup_jobs WHERE account_id=?1 AND started_at_ms<=?2",
            params![self.account_id, expires_at],
        )?;
        self.conn.execute(
            "INSERT INTO backup_jobs(account_id, job_id, kind, started_at_ms, status)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                self.account_id,
                job.job_id,
                job.kind.as_str(),
                started_at,
                job.status
            ],
        )?;
        self.conn.execute(
            "DELETE FROM backup_jobs WHERE id IN (
                 SELECT id FROM backup_jobs WHERE account_id=?1
                 ORDER BY started_at_ms DESC, id DESC LIMIT -1 OFFSET ?2
             )",
            params![self.account_id, JOB_CAP],
        )?;
        Ok(())
    }

    pub fn update_job_status(
        &self,
        job_id: [u8; 16],
        status: &[u8],
        now_ms: u64,
    ) -> Result<bool, EngramStoreError> {
        let expires_at = sql_u64(now_ms)? - KEY_JOB_TTL_MS;
        self.conn.execute(
            "DELETE FROM backup_jobs WHERE account_id=?1 AND started_at_ms<=?2",
            params![self.account_id, expires_at],
        )?;
        let changed = self.conn.execute(
            "UPDATE backup_jobs SET status=?3 WHERE account_id=?1 AND job_id=?2",
            params![self.account_id, job_id, status],
        )?;
        Ok(changed == 1)
    }

    /// Make the outcome readable when an unfinished job was already too old
    /// to appear in status. The original start remains in the reply itself.
    pub fn finish_recovered_job(
        &self,
        job: &BackupJob,
        status: &[u8],
        now_ms: u64,
    ) -> Result<(), EngramStoreError> {
        let now = sql_u64(now_ms)?;
        self.conn.execute(
            "UPDATE backup_jobs SET status=?3, started_at_ms=CASE
                WHEN started_at_ms<=?4 THEN ?5 ELSE started_at_ms END
             WHERE account_id=?1 AND job_id=?2 AND status=?6",
            params![
                self.account_id,
                job.job_id,
                status,
                now - KEY_JOB_TTL_MS,
                now,
                job.status
            ],
        )?;
        Ok(())
    }

    /// Replacing a pause that is still active preserves when it began.
    pub fn put_pause(&self, pause: BackupPause) -> Result<(), EngramStoreError> {
        self.conn.execute(
            "INSERT INTO backup_pause(account_id, started_at_ms, until_at_ms) VALUES(?1, ?2, ?3)
             ON CONFLICT(account_id) DO UPDATE SET
                 started_at_ms=CASE
                      WHEN backup_pause.started_at_ms<=excluded.started_at_ms AND
                        (backup_pause.until_at_ms IS NULL OR
                         (backup_pause.until_at_ms>excluded.started_at_ms AND
                          backup_pause.until_at_ms-excluded.started_at_ms<=?4))
                     THEN backup_pause.started_at_ms ELSE excluded.started_at_ms END,
                 until_at_ms=excluded.until_at_ms",
            params![
                self.account_id,
                sql_u64(pause.started_at_ms)?,
                pause.until_at_ms.map(sql_u64).transpose()?,
                MAX_BACKUP_PAUSE_MS as i64
            ],
        )?;
        Ok(())
    }

    pub fn clear_pause(&self) -> Result<bool, EngramStoreError> {
        Ok(self.conn.execute(
            "DELETE FROM backup_pause WHERE account_id=?1",
            params![self.account_id],
        )? == 1)
    }

    /// Delete only an expired or impossible timed pause; a concurrent extension must survive.
    pub fn clear_expired_pause(&self, now_ms: u64) -> Result<bool, EngramStoreError> {
        let now = sql_u64(now_ms)?;
        Ok(self.conn.execute(
            "DELETE FROM backup_pause WHERE account_id=?1 AND until_at_ms IS NOT NULL
             AND (until_at_ms<=?2 OR until_at_ms>?3 OR until_at_ms<=started_at_ms
                  OR until_at_ms-started_at_ms>?4)",
            params![
                self.account_id,
                now,
                now.saturating_add(MAX_BACKUP_PAUSE_MS as i64),
                MAX_BACKUP_PAUSE_MS as i64
            ],
        )? == 1)
    }

    pub fn record_recovery_code_set_at(&self, set_at_ms: u64) -> Result<(), EngramStoreError> {
        self.conn.execute(
            "INSERT INTO recovery_code_record(account_id, set_at_ms) VALUES(?1, ?2)
             ON CONFLICT(account_id) DO UPDATE SET set_at_ms=excluded.set_at_ms",
            params![self.account_id, sql_u64(set_at_ms)?],
        )?;
        Ok(())
    }
}
