use super::{BackupAppWrite, EngramStore, EngramStoreError};
use crate::{get_optional_unsigned, get_unsigned, invalid_fold_data, sql_u64, GenerationTrigger};
use rusqlite::{params, OptionalExtension, Row};

const HISTORY_CAP: u32 = 100;
const COLUMNS: &str = "id, started_at_ms, ended_at_ms, trigger, outcome, generation, bytes_uploaded, objects_uploaded, code, reason";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupRunTrigger {
    Capture(GenerationTrigger),
    Retry,
    Skipped,
}

impl BackupRunTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Capture(trigger) => trigger.as_str(),
            Self::Retry => "retry",
            Self::Skipped => "skipped",
        }
    }

    fn parse(value: &str) -> rusqlite::Result<Self> {
        match value {
            "retry" => Ok(Self::Retry),
            "skipped" => Ok(Self::Skipped),
            value => GenerationTrigger::parse(value).map(Self::Capture),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupRunOutcome {
    Published,
    Staged,
    Skipped,
    Failed,
}

impl BackupRunOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Staged => "staged",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> rusqlite::Result<Self> {
        match value {
            "published" => Ok(Self::Published),
            "staged" => Ok(Self::Staged),
            "skipped" => Ok(Self::Skipped),
            "failed" => Ok(Self::Failed),
            _ => Err(invalid_fold_data("unknown backup run outcome")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRun {
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub trigger: BackupRunTrigger,
    pub outcome: BackupRunOutcome,
    pub generation: Option<u64>,
    pub bytes_uploaded: u64,
    pub objects_uploaded: u64,
    pub code: Option<String>,
    pub reason: Option<String>,
}

/// A paging boundary contains its own sort keys, so pruning the boundary row
/// does not change where a later page starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupRunPosition {
    pub started_at_ms: u64,
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRunRow {
    pub id: u64,
    pub run: BackupRun,
}

impl BackupRunRow {
    pub const fn position(&self) -> BackupRunPosition {
        BackupRunPosition {
            started_at_ms: self.run.started_at_ms,
            id: self.id,
        }
    }
}

impl EngramStore {
    /// Fetch at most 100 runs, newest first, optionally starting strictly
    /// before the supplied paging boundary.
    pub fn backup_run_history(
        &self,
        account_id: [u8; 16],
        before: Option<BackupRunPosition>,
        limit: u32,
    ) -> Result<Vec<BackupRunRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let limit = limit.min(HISTORY_CAP);
                let rows = if let Some(before) = before {
                    conn.prepare(&format!(
                    "SELECT {COLUMNS} FROM backup_run_history WHERE account_id=?1
                     AND (started_at_ms, id)<(?2, ?3) ORDER BY started_at_ms DESC, id DESC LIMIT ?4"
                ))?
                    .query_map(
                        params![
                            account_id,
                            sql_u64(before.started_at_ms)?,
                            sql_u64(before.id)?,
                            limit
                        ],
                        decode_run,
                    )?
                    .collect::<rusqlite::Result<_>>()?
                } else {
                    conn.prepare(&format!(
                        "SELECT {COLUMNS} FROM backup_run_history WHERE account_id=?1
                     ORDER BY started_at_ms DESC, id DESC LIMIT ?2"
                    ))?
                    .query_map(params![account_id, limit], decode_run)?
                    .collect::<rusqlite::Result<_>>()?
                };
                Ok(rows)
            })
            .map_err(Into::into)
    }
}

impl BackupAppWrite<'_> {
    /// Store the run, or extend the most recent row for a consecutive
    /// identical skip. Retention and the write commit together.
    pub fn record_run(&self, run: &BackupRun) -> Result<(), EngramStoreError> {
        let started_at = sql_u64(run.started_at_ms)?;
        let ended_at = sql_u64(run.ended_at_ms)?;
        if ended_at < started_at {
            return Err(crate::store_conflict("backup_run_ends_before_start").into());
        }
        if run.trigger == BackupRunTrigger::Skipped && run.outcome == BackupRunOutcome::Skipped {
            let latest = self.conn.query_row(
                "SELECT id, started_at_ms, trigger, outcome, code, reason FROM backup_run_history
                 WHERE account_id=?1 ORDER BY started_at_ms DESC, id DESC LIMIT 1",
                params![self.account_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?, row.get::<_, Option<String>>(4)?, row.get::<_, Option<String>>(5)?)),
            ).optional()?;
            if let Some((id, previous_start, trigger, outcome, code, reason)) = latest {
                if previous_start <= started_at
                    && trigger == "skipped"
                    && outcome == "skipped"
                    && code == run.code
                    && reason == run.reason
                {
                    self.conn.execute(
                        "UPDATE backup_run_history SET ended_at_ms=MAX(ended_at_ms,?2) WHERE id=?1",
                        params![id, ended_at],
                    )?;
                    return Ok(());
                }
            }
        }
        self.conn.execute(
            "INSERT INTO backup_run_history(account_id, started_at_ms, ended_at_ms, trigger, outcome,
                 generation, bytes_uploaded, objects_uploaded, code, reason)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![self.account_id, started_at, ended_at, run.trigger.as_str(), run.outcome.as_str(),
                run.generation.map(sql_u64).transpose()?, sql_u64(run.bytes_uploaded)?,
                sql_u64(run.objects_uploaded)?, run.code, run.reason],
        )?;
        self.conn.execute(
            "DELETE FROM backup_run_history WHERE id IN (
                 SELECT id FROM backup_run_history WHERE account_id=?1
                 ORDER BY started_at_ms DESC, id DESC LIMIT -1 OFFSET ?2
             )",
            params![self.account_id, HISTORY_CAP],
        )?;
        Ok(())
    }
}

fn decode_run(row: &Row<'_>) -> rusqlite::Result<BackupRunRow> {
    Ok(BackupRunRow {
        id: get_unsigned(row, 0)?,
        run: BackupRun {
            started_at_ms: get_unsigned(row, 1)?,
            ended_at_ms: get_unsigned(row, 2)?,
            trigger: BackupRunTrigger::parse(&row.get::<_, String>(3)?)?,
            outcome: BackupRunOutcome::parse(&row.get::<_, String>(4)?)?,
            generation: get_optional_unsigned(row, 5)?,
            bytes_uploaded: get_unsigned(row, 6)?,
            objects_uploaded: get_unsigned(row, 7)?,
            code: row.get(8)?,
            reason: row.get(9)?,
        },
    })
}
