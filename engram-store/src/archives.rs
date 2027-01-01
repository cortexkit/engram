//! Local archive metadata and the archive variants of the cut lifecycle.

use std::collections::BTreeMap;

use super::{
    cut_load, cut_save, fixed_bytes, get_unsigned,
    hub_cuts::{
        abort_source, drop_source_reservation, insert_takeover, latch_source, receiver_cut,
        resume_takeover, source_handoff_progress, HubTakeover, HubTakeoverRequest,
    },
    index_error, sql_u64, store_conflict, CutOutcome, CutRow, CutState, EngramStore,
    EngramStoreError,
};
use cortexkit_store::Migration;
use rusqlite::{params, Connection, OptionalExtension};

/// A file has no sending bus box (the device identity a hub cut uses as its author).
pub const ARCHIVE_NO_SENDING_BOX: [u8; 16] = [0; 16];

pub(crate) const MIGRATION: Migration = Migration {
    version: 75,
    statements: r#"
    CREATE TABLE session_archive_jobs (
        cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id) CHECK(length(cut_id)=16),
        protection TEXT NOT NULL CHECK(protection IN ('account_keys','password')),
        account_id BLOB CHECK(length(account_id)=16),
        ticket_fingerprint BLOB CHECK(length(ticket_fingerprint)=32),
        label_json TEXT NOT NULL CHECK(json_valid(label_json)),
        created_at INTEGER NOT NULL CHECK(created_at>=0),
        state TEXT NOT NULL CHECK(state IN ('writing','written','failed','aborted')),
        failure_code TEXT,
        failure_detail TEXT,
        CHECK((protection='account_keys')=(account_id IS NOT NULL)),
        CHECK((protection='password')=(ticket_fingerprint IS NOT NULL))
    ) STRICT;

    CREATE TABLE session_archive_records (
        archive_id BLOB PRIMARY KEY CHECK(length(archive_id)=16),
        size INTEGER NOT NULL CHECK(size>=0),
        sha256 BLOB NOT NULL CHECK(length(sha256)=32),
        created_at INTEGER NOT NULL CHECK(created_at>=0),
        protection TEXT NOT NULL CHECK(protection IN ('account_keys','password')),
        spent INTEGER NOT NULL DEFAULT 0 CHECK(spent IN (0,1)),
        writing_cut_id BLOB REFERENCES session_archive_jobs(cut_id)
    ) STRICT;

    CREATE TABLE session_archive_restore_links (
        cut_id BLOB PRIMARY KEY REFERENCES session_hub_takeover_jobs(cut_id) CHECK(length(cut_id)=16),
        archive_id BLOB NOT NULL CHECK(length(archive_id)=16),
        protection TEXT NOT NULL CHECK(protection IN ('account_keys','password')),
        ticket_fingerprint BLOB CHECK(length(ticket_fingerprint)=32),
        agent_id TEXT NOT NULL,
        participants_json TEXT NOT NULL CHECK(json_valid(participants_json)),
        CHECK((protection='password')=(ticket_fingerprint IS NOT NULL))
    ) STRICT;
    CREATE INDEX session_archive_restore_by_archive ON session_archive_restore_links(archive_id);

    CREATE TABLE session_archive_import_uploads (
        upload_id BLOB PRIMARY KEY CHECK(length(upload_id)=16),
        caller_key TEXT NOT NULL UNIQUE,
        size INTEGER NOT NULL CHECK(size>=0),
        landed INTEGER NOT NULL CHECK(landed BETWEEN 0 AND size),
        state TEXT NOT NULL CHECK(state IN ('open','publishing','committed')),
        last_activity INTEGER NOT NULL CHECK(last_activity>=0),
        sha256 BLOB CHECK(length(sha256)=32),
        archive_id BLOB CHECK(length(archive_id)=16),
        CHECK((state='open')=(sha256 IS NULL)),
        CHECK((state='open')=(archive_id IS NULL)),
        CHECK(state='open' OR landed=size)
    ) STRICT;
    CREATE UNIQUE INDEX session_archive_publishing_id ON session_archive_import_uploads(archive_id)
        WHERE state='publishing';
    "#,
};

/// A kind of cut, distinct from the SQL route used by lifecycle clears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCutKind {
    Cloud,
    Hub,
    Archive,
    Restore,
}

/// The metadata row that currently owns an archive's final filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveIdOwner {
    Record,
    WritingJob,
    PublishingUpload { upload_id: [u8; 16] },
}

/// Protection recorded at source admission. A fingerprint is the SHA-256 of
/// the ticket handle, never the handle or a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveSealProtection {
    AccountKeys { account_id: [u8; 16] },
    Password { ticket_fingerprint: [u8; 32] },
}

impl ArchiveSealProtection {
    pub(crate) fn ticket_fingerprint(self) -> Option<[u8; 32]> {
        match self {
            Self::AccountKeys { .. } => None,
            Self::Password { ticket_fingerprint } => Some(ticket_fingerprint),
        }
    }
}

/// A new archive source job's metadata, after protection and label validation.
pub struct ArchiveSealRequest<'a> {
    pub protection: ArchiveSealProtection,
    pub label_json: &'a str,
    pub created_at: u64,
    pub owner: Option<&'a crate::hub_cuts::owner::CutOwner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveJobState {
    Writing,
    Written,
    Failed,
    Aborted,
}

/// Stored source metadata. The archive ID is the cut ID used to read the job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveJob {
    pub protection: ArchiveSealProtection,
    pub label_json: String,
    pub created_at: u64,
    pub state: ArchiveJobState,
    pub failure_code: Option<String>,
    pub failure_detail: Option<String>,
}

pub struct ArchiveSource {
    pub row: CutRow,
    pub job: ArchiveJob,
    pub handoff: BTreeMap<String, String>,
}

impl ArchiveSource {
    fn is_writing(&self) -> bool {
        self.job.state == ArchiveJobState::Writing
            && self.row.state == CutState::Pending
            && self.row.fenced
            && !self.row.abort_requested
    }
}

/// Verified file identity and the two label fields needed to replay admission.
/// A missing fingerprint means account-key protection; otherwise it is the
/// SHA-256 of a password ticket's handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRestoreLink {
    pub archive_id: [u8; 16],
    pub ticket_fingerprint: Option<[u8; 32]>,
    pub agent_id: String,
    pub participants_json: String,
}

/// Metadata for a published local archive file, whether written or imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRecord {
    pub archive_id: [u8; 16],
    pub size: u64,
    pub sha256: [u8; 32],
    pub created_at: u64,
    pub protection: String,
    pub spent: bool,
}

fn read_archive_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ArchiveRecord> {
    Ok(ArchiveRecord {
        archive_id: fixed_bytes(row.get(0)?, "invalid archive record ID")?,
        size: get_unsigned(row, 1)?,
        sha256: fixed_bytes(row.get(2)?, "invalid archive record hash")?,
        created_at: get_unsigned(row, 3)?,
        protection: row.get(4)?,
        spent: row.get(5)?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveUploadState {
    Open,
    Publishing {
        archive_id: [u8; 16],
        sha256: [u8; 32],
    },
    Committed {
        archive_id: [u8; 16],
        sha256: [u8; 32],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveUpload {
    pub upload_id: [u8; 16],
    pub size: u64,
    pub landed: u64,
    pub state: ArchiveUploadState,
}

const UPLOAD_FIELDS: &str = "upload_id,size,landed,state,archive_id,sha256";

fn read_archive_upload(row: &rusqlite::Row<'_>) -> rusqlite::Result<ArchiveUpload> {
    let archive_id = || fixed_bytes(row.get(4)?, "invalid imported archive ID");
    let state = match row.get::<_, String>(3)?.as_str() {
        "open" => ArchiveUploadState::Open,
        "publishing" => ArchiveUploadState::Publishing {
            archive_id: archive_id()?,
            sha256: fixed_bytes(row.get(5)?, "invalid archive upload hash")?,
        },
        "committed" => ArchiveUploadState::Committed {
            archive_id: archive_id()?,
            sha256: fixed_bytes(row.get(5)?, "invalid archive upload hash")?,
        },
        _ => return Err(index_error("invalid archive upload state")),
    };
    Ok(ArchiveUpload {
        upload_id: fixed_bytes(row.get(0)?, "invalid archive upload ID")?,
        size: get_unsigned(row, 1)?,
        landed: get_unsigned(row, 2)?,
        state,
    })
}

fn expect_upload_change(changed: usize) -> rusqlite::Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(index_error("archive upload changed outside its lock"))
    }
}

/// Classify an existing cut using its route and archive-specific child rows.
pub(crate) fn session_cut_kind(
    conn: &Connection,
    id: [u8; 16],
) -> rusqlite::Result<Option<SessionCutKind>> {
    let links = crate::hub_cuts::receiver_mode::ReceiverMode::for_cut(conn, id)?.restore_links();
    conn.query_row(
        &format!(
            "SELECT CASE
            WHEN route='cloud' THEN 'cloud'
            WHEN EXISTS(SELECT 1 FROM session_archive_jobs WHERE cut_id=?1) THEN 'archive'
            WHEN EXISTS(SELECT 1 FROM {links} WHERE cut_id=?1) THEN 'restore'
            ELSE 'hub' END
         FROM session_cuts WHERE cut_id=?1"
        ),
        params![id],
        |r| match r.get::<_, String>(0)?.as_str() {
            "cloud" => Ok(SessionCutKind::Cloud),
            "hub" => Ok(SessionCutKind::Hub),
            "archive" => Ok(SessionCutKind::Archive),
            "restore" => Ok(SessionCutKind::Restore),
            _ => Err(index_error("invalid cut kind")),
        },
    )
    .optional()
}

/// Read the owner using the caller's transaction. Publication must do the
/// check and ownership change under the archive ID's file lock, not use a
/// detached snapshot. Multiple matching rows are an invariant error.
pub(crate) fn archive_id_owner(
    conn: &Connection,
    id: [u8; 16],
) -> rusqlite::Result<Option<ArchiveIdOwner>> {
    let mut query = conn.prepare_cached(
        "SELECT 1,NULL FROM session_archive_records WHERE archive_id=?1
         UNION ALL SELECT 2,NULL FROM session_archive_jobs WHERE cut_id=?1 AND state='writing'
         UNION ALL SELECT 3,upload_id FROM session_archive_import_uploads WHERE archive_id=?1 AND state='publishing'",
    )?;
    let mut rows = query.query(params![id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let owner = match row.get::<_, i64>(0)? {
        1 => ArchiveIdOwner::Record,
        2 => ArchiveIdOwner::WritingJob,
        3 => ArchiveIdOwner::PublishingUpload {
            upload_id: fixed_bytes(row.get(1)?, "invalid archive upload ID")?,
        },
        _ => return Err(index_error("invalid archive owner")),
    };
    if rows.next()?.is_some() {
        return Err(index_error("multiple owners for archive ID"));
    }
    Ok(Some(owner))
}

/// Insert a writing job after the cut has been saved and its archive ID checked
/// for ownership. The caller runs all three in one write transaction, so no
/// other writer can claim the ID between the check and this insert.
pub(crate) fn insert_archive_job(
    conn: &Connection,
    id: [u8; 16],
    request: &ArchiveSealRequest<'_>,
) -> rusqlite::Result<()> {
    let (protection, account_id) = match request.protection {
        ArchiveSealProtection::AccountKeys { account_id } => ("account_keys", Some(account_id)),
        ArchiveSealProtection::Password { .. } => ("password", None),
    };
    conn.execute(
        "INSERT INTO session_archive_jobs(cut_id,protection,account_id,ticket_fingerprint,label_json,created_at,state)
         VALUES(?1,?2,?3,?4,?5,?6,'writing')",
        params![id, protection, account_id, request.protection.ticket_fingerprint(), request.label_json, sql_u64(request.created_at)?],
    )?;
    Ok(())
}

/// Insert the record of a file that no cut of this store wrote.
fn insert_archive_record(conn: &Connection, record: &ArchiveRecord) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection)
         VALUES (?1,?2,?3,?4,?5)",
        params![
            record.archive_id,
            sql_u64(record.size)?,
            record.sha256,
            sql_u64(record.created_at)?,
            record.protection
        ],
    )?;
    Ok(())
}

/// Read a source job by its cut ID within an existing transaction.
pub(crate) fn archive_job(conn: &Connection, id: [u8; 16]) -> rusqlite::Result<Option<ArchiveJob>> {
    conn.query_row(
        "SELECT protection,account_id,ticket_fingerprint,label_json,created_at,state,failure_code,failure_detail
         FROM session_archive_jobs WHERE cut_id=?1",
        params![id],
        |r| {
            let protection = match r.get::<_, String>(0)?.as_str() {
                "account_keys" => ArchiveSealProtection::AccountKeys { account_id: fixed_bytes(r.get(1)?, "invalid archive account ID")? },
                "password" => ArchiveSealProtection::Password { ticket_fingerprint: fixed_bytes(r.get(2)?, "invalid archive ticket fingerprint")? },
                _ => return Err(index_error("invalid archive job protection")),
            };
            let state = match r.get::<_, String>(5)?.as_str() {
                "writing" => ArchiveJobState::Writing,
                "written" => ArchiveJobState::Written,
                "failed" => ArchiveJobState::Failed,
                "aborted" => ArchiveJobState::Aborted,
                _ => return Err(index_error("invalid archive job state")),
            };
            Ok(ArchiveJob { protection, label_json: r.get(3)?, created_at: get_unsigned(r, 4)?, state, failure_code: r.get(6)?, failure_detail: r.get(7)? })
        },
    ).optional()
}

fn archive_source(conn: &Connection, id: [u8; 16]) -> rusqlite::Result<Option<ArchiveSource>> {
    let Some(job) = archive_job(conn, id)? else {
        return Ok(None);
    };
    let row = cut_load(conn, id)?
        .filter(|row| row.local)
        .ok_or_else(|| index_error("missing archive source cut"))?;
    let handoff = if row.handoff_started && !row.archive_kept_copy {
        source_handoff_progress(conn, id)?
    } else {
        BTreeMap::new()
    };
    Ok(Some(ArchiveSource { row, job, handoff }))
}

fn writing_archive_source(
    conn: &Connection,
    id: [u8; 16],
) -> rusqlite::Result<Option<ArchiveSource>> {
    let source = archive_source(conn, id)?.filter(ArchiveSource::is_writing);
    if source.is_some() && archive_id_owner(conn, id)? != Some(ArchiveIdOwner::WritingJob) {
        return Err(index_error("live archive source does not own its ID"));
    }
    Ok(source)
}

pub(crate) fn restore_link(
    conn: &Connection,
    id: [u8; 16],
) -> rusqlite::Result<Option<ArchiveRestoreLink>> {
    let links = crate::hub_cuts::receiver_mode::ReceiverMode::for_cut(conn, id)?.restore_links();
    conn.query_row(
        &format!("SELECT archive_id,ticket_fingerprint,agent_id,participants_json FROM {links} WHERE cut_id=?1"),
        params![id],
        |r| Ok(ArchiveRestoreLink {
            archive_id: fixed_bytes(r.get(0)?, "invalid restore archive ID")?,
            ticket_fingerprint: r.get::<_, Option<Vec<u8>>>(1)?.map(|bytes| fixed_bytes(bytes, "invalid restore ticket fingerprint")).transpose()?,
            agent_id: r.get(2)?,
            participants_json: r.get(3)?,
        }),
    ).optional()
}

/// Mark a restore's source archive as spent inside the cut's accept transaction.
/// A move between computers has no restore link, so accepting one leaves
/// archive records alone.
pub(crate) fn mark_restore_spent(conn: &Connection, cut_id: [u8; 16]) -> rusqlite::Result<()> {
    let links =
        crate::hub_cuts::receiver_mode::ReceiverMode::for_cut(conn, cut_id)?.restore_links();
    conn.execute(
        &format!(
            "UPDATE session_archive_records SET spent=1
         WHERE spent=0 AND archive_id=(SELECT archive_id FROM {links} WHERE cut_id=?1)"
        ),
        params![cut_id],
    )?;
    Ok(())
}

fn replay_restore(
    conn: &Connection,
    id: [u8; 16],
    archive_id: [u8; 16],
    ticket_fingerprint: Option<[u8; 32]>,
) -> rusqlite::Result<Option<(HubTakeover, ArchiveRestoreLink)>> {
    let Some(link) = restore_link(conn, id)? else {
        return if cut_load(conn, id)?.is_some() {
            Err(store_conflict("id_reused"))
        } else {
            Ok(None)
        };
    };
    if link.archive_id != archive_id || link.ticket_fingerprint != ticket_fingerprint {
        return Err(store_conflict("id_reused"));
    }
    let job =
        receiver_cut(conn, id, false)?.ok_or_else(|| index_error("missing restore takeover"))?;
    Ok(Some((resume_takeover(conn, job)?, link)))
}

// No row and a row from an import are distinct: only the latter is published.
fn archive_writing_cut(
    conn: &Connection,
    id: [u8; 16],
) -> rusqlite::Result<Option<Option<CutRow>>> {
    let writing_cut_id: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT writing_cut_id FROM session_archive_records WHERE archive_id=?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    writing_cut_id
        .map(|cut_id| match cut_id {
            None => Ok(None),
            Some(id) => cut_load(conn, fixed_bytes(id, "invalid archive writing cut ID")?)?
                .map(Some)
                .ok_or_else(|| index_error("missing archive writing cut")),
        })
        .transpose()
}

fn archive_source_released(cut: &CutRow) -> bool {
    cut.state == CutState::Published && (cut.archive_kept_copy || cut.handoff_started)
}

fn may_keep_archive_copy(outcome: &CutOutcome) -> bool {
    matches!(outcome, CutOutcome::Refused { code, .. } if matches!(
        code.as_str(), "cut_end_mismatch" | "cut_digest_mismatch" | "cut_pending_handoff"
    ))
}

fn restore_record_available(conn: &Connection, id: [u8; 16]) -> rusqlite::Result<bool> {
    match archive_writing_cut(conn, id)? {
        None => Ok(false),
        Some(None) => Ok(true),
        Some(Some(cut)) => Ok(archive_source_released(&cut)),
    }
}

impl EngramStore {
    pub fn archive_upload_for_key(
        &self,
        caller_key: &str,
    ) -> Result<Option<ArchiveUpload>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {UPLOAD_FIELDS} FROM session_archive_import_uploads WHERE caller_key=?1"),
                params![caller_key],
                read_archive_upload,
            ).optional()
        })?)
    }

    pub fn archive_upload(&self, id: [u8; 16]) -> Result<Option<ArchiveUpload>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {UPLOAD_FIELDS} FROM session_archive_import_uploads WHERE upload_id=?1"
                ),
                params![id],
                read_archive_upload,
            )
            .optional()
        })?)
    }

    pub fn archive_uploads(&self) -> Result<Vec<ArchiveUpload>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut query = conn.prepare(&format!(
                "SELECT {UPLOAD_FIELDS} FROM session_archive_import_uploads"
            ))?;
            let rows = query.query_map([], read_archive_upload)?;
            rows.collect()
        })?)
    }

    pub fn start_archive_upload(
        &self,
        id: [u8; 16],
        caller_key: &str,
        size: u64,
        now: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_archive_import_uploads (upload_id,caller_key,size,landed,state,last_activity)
                 VALUES (?1,?2,?3,0,'open',?4)",
                params![id, caller_key, sql_u64(size)?, sql_u64(now)?],
            )?;
            Ok(())
        })
    }

    /// Call only after the part's landed prefix has been synced, under the upload lock.
    pub fn advance_archive_upload(
        &self,
        upload: ArchiveUpload,
        landed: u64,
        now: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            expect_upload_change(conn.execute(
                "UPDATE session_archive_import_uploads SET landed=?2,last_activity=?3
                 WHERE upload_id=?1 AND state='open' AND landed=?4 AND landed<=?2",
                params![
                    upload.upload_id,
                    sql_u64(landed)?,
                    sql_u64(now)?,
                    sql_u64(upload.landed)?
                ],
            )?)?;
            Ok(())
        })
    }

    pub fn idle_archive_uploads(
        &self,
        cutoff: u64,
    ) -> Result<Vec<([u8; 16], u64)>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT upload_id,last_activity FROM session_archive_import_uploads WHERE state='open' AND last_activity<=?1",
            )?;
            let rows = query.query_map(params![sql_u64(cutoff)?], |row| {
                Ok((fixed_bytes(row.get(0)?, "invalid archive upload ID")?, super::get_unsigned(row, 1)?))
            })?;
            rows.collect()
        })?)
    }

    /// Recheck expiry under the upload lock, in case the candidate was touched
    /// or committed since the sweep selected it.
    pub fn expire_archive_upload(
        &self,
        id: [u8; 16],
        last_activity: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            Ok(conn.execute(
                "DELETE FROM session_archive_import_uploads WHERE upload_id=?1 AND state='open' AND last_activity=?2",
                params![id, sql_u64(last_activity)?],
            )? == 1)
        })
    }

    /// Retire an upload whose durable bytes are lost. The caller holds the
    /// upload lock, plus the archive ID lock if publication has reserved the
    /// archive ID.
    pub fn retire_archive_upload(&self, upload: ArchiveUpload) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = match upload.state {
                ArchiveUploadState::Open => conn.execute(
                    "DELETE FROM session_archive_import_uploads WHERE upload_id=?1 AND state='open' AND landed=?2",
                    params![upload.upload_id, sql_u64(upload.landed)?],
                )?,
                ArchiveUploadState::Publishing { archive_id, sha256 } => {
                    if archive_id_owner(conn, archive_id)? != Some(ArchiveIdOwner::PublishingUpload { upload_id: upload.upload_id }) {
                        return Err(index_error("archive upload does not own its final file"));
                    }
                    conn.execute(
                        "DELETE FROM session_archive_import_uploads WHERE upload_id=?1 AND state='publishing' AND archive_id=?2 AND sha256=?3",
                        params![upload.upload_id, archive_id, sha256],
                    )?
                }
                ArchiveUploadState::Committed { .. } => 0,
            };
            expect_upload_change(changed)
        })
    }

    /// Reserve an unowned final filename under both the upload and archive ID locks.
    pub fn publish_archive_upload(
        &self,
        upload_id: [u8; 16],
        archive_id: [u8; 16],
        sha256: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if archive_id_owner(conn, archive_id)?.is_some() {
                return Err(store_conflict("id_reused"));
            }
            expect_upload_change(conn.execute(
                "UPDATE session_archive_import_uploads SET state='publishing',archive_id=?2,sha256=?3
                 WHERE upload_id=?1 AND state='open' AND landed=size",
                params![upload_id, archive_id, sha256],
            )?)?;
            Ok(())
        })
    }

    /// Transfer ownership to the record only after the final filename is durable.
    pub fn finish_archive_upload(
        &self,
        upload_id: [u8; 16],
        record: &ArchiveRecord,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if archive_id_owner(conn, record.archive_id)? != Some(ArchiveIdOwner::PublishingUpload { upload_id }) {
                return Err(index_error("archive upload does not own its final file"));
            }
            expect_upload_change(conn.execute(
                "UPDATE session_archive_import_uploads SET state='committed'
                 WHERE upload_id=?1 AND state='publishing' AND archive_id=?2 AND sha256=?3 AND size=?4",
                params![upload_id, record.archive_id, record.sha256, sql_u64(record.size)?],
            )?)?;
            insert_archive_record(conn, record)
        })
    }

    /// Reusing identical bytes never replaces the metadata of the existing record.
    pub fn reuse_archive_record(
        &self,
        upload_id: [u8; 16],
        record: &ArchiveRecord,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            expect_upload_change(conn.execute(
                "UPDATE session_archive_import_uploads SET state='committed',archive_id=?2,sha256=?3
                 WHERE upload_id=?1 AND state='open' AND landed=size AND size=?4 AND EXISTS (
                     SELECT 1 FROM session_archive_records WHERE archive_id=?2 AND sha256=?3 AND size=?4
                 )",
                params![upload_id, record.archive_id, record.sha256, sql_u64(record.size)?],
            )?)?;
            Ok(())
        })
    }

    /// Record a published file that this store doesn't know. Returns `false` if
    /// its ID has an owner by now. The caller holds the archive ID lock since
    /// before it read the file.
    pub fn add_archive_record(&self, record: &ArchiveRecord) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if archive_id_owner(conn, record.archive_id)?.is_some() {
                return Ok(false);
            }
            insert_archive_record(conn, record)?;
            Ok(true)
        })
    }

    /// List only published files, newest first, with ties ordered by archive ID.
    pub fn archive_records(&self) -> Result<Vec<ArchiveRecord>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT archive_id,size,sha256,created_at,protection,spent
                 FROM session_archive_records ORDER BY created_at DESC, archive_id ASC",
            )?;
            let rows = query.query_map([], read_archive_record)?;
            rows.collect()
        })?)
    }

    pub fn archive_record(&self, id: [u8; 16]) -> Result<Option<ArchiveRecord>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT archive_id,size,sha256,created_at,protection,spent
                 FROM session_archive_records WHERE archive_id=?1",
                params![id],
                read_archive_record,
            )
            .optional()
        })?)
    }

    /// Delete an unreferenced record together with its file. `remove_file` runs
    /// inside the write transaction, after all checks: if it fails, the record
    /// stays and the call can be repeated. If the program ends before the commit,
    /// a record without a file is left, which can be deleted in the same way. A
    /// file without a record would be listed as a new one after the next start.
    /// The caller holds the archive ID lock, so no publication can put a new file
    /// under this name meanwhile.
    pub fn delete_archive_record(
        &self,
        id: [u8; 16],
        remove_file: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let writing_cut = archive_writing_cut(conn, id)?
                .ok_or_else(|| store_conflict("archive_not_found"))?;
            if writing_cut
                .is_some_and(|cut| cut.state != CutState::Aborted && !archive_source_released(&cut))
            {
                return Err(store_conflict("archive_in_use"));
            }
            // Restore admission checks the record and inserts its link in the
            // same kind of write transaction, so it cannot slip past this check.
            let restore_in_use: bool = conn.query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM session_archive_restore_links l
                    JOIN session_hub_takeover_jobs j USING(cut_id)
                    WHERE l.archive_id=?1 AND j.phase NOT IN ('aborted','released')
                    UNION ALL
                    SELECT 1 FROM session_staged_archive_restore_links l
                    JOIN session_staged_takeover_jobs j USING(cut_id)
                    WHERE l.archive_id=?1 AND j.phase NOT IN ('aborted','released')
                )",
                params![id],
                |row| row.get(0),
            )?;
            if restore_in_use {
                return Err(store_conflict("archive_in_use"));
            }
            conn.execute(
                "DELETE FROM session_archive_records WHERE archive_id=?1",
                params![id],
            )?;
            remove_file().map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
        })
    }

    /// Check for a published archive record. A locally written archive is
    /// eligible only after its writing cut releases; callers also check the file.
    pub fn archive_available_for_restore(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        Ok(self
            .inner
            .with_conn(|conn| restore_record_available(conn, id))?)
    }

    /// Classify a cut before dispatching to route-specific code. Unlike
    /// `session_cut_is_hub`, this distinguishes ordinary hub cuts from archives
    /// and restores even though all three share the SQL `hub` route.
    pub fn session_cut_kind(
        &self,
        id: [u8; 16],
    ) -> Result<Option<SessionCutKind>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| session_cut_kind(conn, id))?)
    }

    /// Read the current owner for inspection. Use the transaction-local query
    /// instead when deciding whether to publish or unlink the final file.
    pub fn archive_id_owner(
        &self,
        id: [u8; 16],
    ) -> Result<Option<ArchiveIdOwner>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| archive_id_owner(conn, id))?)
    }

    /// Read a source job in any state, including terminal rows retained for replay.
    pub fn archive_job(&self, id: [u8; 16]) -> Result<Option<ArchiveJob>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| archive_job(conn, id))?)
    }

    /// Read the source cut and archive job together, without hub upload metadata.
    pub fn archive_source(&self, id: [u8; 16]) -> Result<Option<ArchiveSource>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| archive_source(conn, id))?)
    }

    /// Releasing an archive hands its sessions off: each session is marked as
    /// handed off on this computer, so nothing here writes to it again. Lease
    /// checks are queued even without enrollment so the handoff journal can
    /// settle sessions that have no lease.
    pub fn release_archive_source(&self, id: [u8; 16]) -> Result<CutOutcome, EngramStoreError> {
        self.release_archive_source_with_copy(id, false)
            .map(|(outcome, _)| outcome)
    }

    /// Return the outcome and whether this call ended a previously open cut.
    pub fn release_archive_source_with_copy(
        &self,
        id: [u8; 16],
        keep_copy: bool,
    ) -> Result<(CutOutcome, bool), EngramStoreError> {
        self.with_session_change(None, |conn| {
            let Some(mut source) = archive_source(conn, id)? else {
                return Ok((CutOutcome::refused("not_found"), false));
            };
            if source.job.state != ArchiveJobState::Written
                || source.row.state != CutState::Published
            {
                return Ok((CutOutcome::refused("archive_not_written"), false));
            }
            if archive_source_released(&source.row) {
                return Ok((CutOutcome::Row(source.row), false));
            }
            if let Some(refusal) = latch_source(conn, &mut source.row, true)? {
                if !keep_copy || !may_keep_archive_copy(&refusal) {
                    return Ok((refusal, false));
                }
                source.row.archive_kept_copy = true;
                // Older programs use this flag to allow restores and to
                // refuse an abort that would remove the published file.
                source.row.handoff_started = true;
                source.row.fenced = false;
                cut_save(conn, &source.row)?;
            }
            drop_source_reservation(conn, id)?;
            Ok((CutOutcome::Row(source.row), true))
        })
    }

    /// Close the cut and remove only the record it produced. The caller must
    /// keep the archive ID lock through removal of the cut's files.
    pub fn abort_archive_source(&self, id: [u8; 16]) -> Result<CutOutcome, EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
            let Some(mut source) = archive_source(conn, id)? else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if source.row.archive_kept_copy || source.row.handoff_started {
                return Ok(CutOutcome::refused("cut_handoff_started"));
            }
            abort_source(conn, &mut source.row, false)?;
            conn.execute(
                "UPDATE session_archive_jobs SET state='aborted' WHERE cut_id=?1 AND state='writing'",
                params![id],
            )?;
            conn.execute(
                "DELETE FROM session_archive_records WHERE archive_id=?1 AND writing_cut_id=?1",
                params![id],
            )?;
            Ok(CutOutcome::Row(source.row))
        })
    }

    /// Whether this store positively knows that writing the archive was given
    /// up, so that a file of that name holds nothing anybody counts on. An ID
    /// that the store has never seen isn't one of these: the store can be new,
    /// or an older copy that was put back.
    pub fn archive_write_given_up(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            // An archive can still be called off after it was written. Its job
            // then stays `written`, and only the cut says so.
            Ok(archive_source(conn, id)?.is_some_and(|source| {
                source.row.state == CutState::Aborted
                    || matches!(
                        source.job.state,
                        ArchiveJobState::Failed | ArchiveJobState::Aborted
                    )
            }))
        })?)
    }

    /// Find jobs whose ownership survived a process restart.
    pub fn writing_archive_ids(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT cut_id FROM session_archive_jobs WHERE state='writing' ORDER BY cut_id",
            )?;
            let rows = query
                .query_map([], |r| fixed_bytes(r.get(0)?, "invalid archive cut ID"))?
                .collect();
            rows
        })?)
    }

    /// Check that the cut still owns its ID. Publication holds the file lock
    /// from this check through the no-replace link.
    pub fn writing_archive_source(
        &self,
        id: [u8; 16],
    ) -> Result<Option<ArchiveSource>, EngramStoreError> {
        Ok(self
            .inner
            .with_conn(|conn| writing_archive_source(conn, id))?)
    }

    /// Make the verified file visible and complete the writing job together.
    /// A closed cut cannot acquire a record, even if its file verified.
    pub fn finish_archive_write(
        &self,
        id: [u8; 16],
        size: u64,
        sha256: [u8; 32],
    ) -> Result<bool, EngramStoreError> {
        let finished = self.with_conn_fenced(|conn| {
            let Some(mut source) = writing_archive_source(conn, id)? else {
                return Ok(false);
            };
            conn.execute(
                "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection,writing_cut_id)
                 SELECT cut_id,?2,?3,created_at,protection,cut_id FROM session_archive_jobs WHERE cut_id=?1",
                params![id, sql_u64(size)?, sha256],
            )?;
            conn.execute(
                "UPDATE session_archive_jobs SET state='written' WHERE cut_id=?1",
                params![id],
            )?;
            source.row.state = CutState::Published;
            cut_save(conn, &source.row)?;
            Ok(true)
        })?;
        if finished {
            self.wake_history_cleanup();
        }
        Ok(finished)
    }

    /// Drop the writing job's ownership while keeping the cut reserved until
    /// abort. The caller holds the file lock until it has removed its files.
    pub fn fail_archive_write(
        &self,
        id: [u8; 16],
        code: &str,
        detail: Option<&str>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if writing_archive_source(conn, id)?.is_some() {
                conn.execute(
                    "UPDATE session_archive_jobs SET state='failed',failure_code=?2,failure_detail=?3
                     WHERE cut_id=?1",
                    params![id, code, detail],
                )?;
            }
            Ok(())
        })?;
        self.wake_history_cleanup();
        Ok(())
    }

    /// Read the verified archive ID and replay label for a restore cut.
    pub fn archive_restore_link(
        &self,
        id: [u8; 16],
    ) -> Result<Option<ArchiveRestoreLink>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| restore_link(conn, id))?)
    }

    /// Check restore replay before file or ticket lookup. A matching link returns
    /// the saved label and current takeover. If the takeover stopped on a
    /// retryable failure, the replay sets it to run again, as a replayed move
    /// does. A different request or cut kind returns `id_reused`.
    pub fn replay_archive_restore(
        &self,
        id: [u8; 16],
        archive_id: [u8; 16],
        ticket_fingerprint: Option<[u8; 32]>,
    ) -> Result<Option<(HubTakeover, ArchiveRestoreLink)>, EngramStoreError> {
        self.with_conn_fenced(|conn| replay_restore(conn, id, archive_id, ticket_fingerprint))
    }

    /// Insert the receiver cut, takeover job and restore link atomically, or
    /// return the matching existing takeover. The caller verifies the file,
    /// checks disk and serializes against removal or replacement of the file.
    /// The transaction rechecks that a published record is available for restore.
    /// `manifest_sha256` must hash the pinned manifest plaintext at admission.
    pub fn start_archive_restore(
        &self,
        id: [u8; 16],
        receiver: [u8; 16],
        link: &ArchiveRestoreLink,
        manifest_sha256: [u8; 32],
    ) -> Result<(HubTakeover, ArchiveRestoreLink), EngramStoreError> {
        self.start_archive_restore_in_mode(
            id,
            receiver,
            link,
            manifest_sha256,
            crate::hub_cuts::receiver_mode::ReceiverMode::Staged,
        )
    }

    pub(crate) fn start_archive_restore_in_mode(
        &self,
        id: [u8; 16],
        receiver: [u8; 16],
        link: &ArchiveRestoreLink,
        manifest_sha256: [u8; 32],
        mode: crate::hub_cuts::receiver_mode::ReceiverMode,
    ) -> Result<(HubTakeover, ArchiveRestoreLink), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if let Some(replay) = replay_restore(conn, id, link.archive_id, link.ticket_fingerprint)? {
                return Ok(replay);
            }
            if !restore_record_available(conn, link.archive_id)? {
                return Err(store_conflict("archive_not_found"));
            }
            let request = HubTakeoverRequest { author: ARCHIVE_NO_SENDING_BOX, sealed_key: vec![0; 81], manifest_sha256 };
            insert_takeover(conn, id, &request, receiver, mode)?;
            let protection = if link.ticket_fingerprint.is_some() { "password" } else { "account_keys" };
            let links = mode.restore_links();
            conn.execute(
                &format!("INSERT INTO {links}(cut_id,archive_id,protection,ticket_fingerprint,agent_id,participants_json)
                 VALUES(?1,?2,?3,?4,?5,?6)"),
                params![id, link.archive_id, protection, link.ticket_fingerprint, link.agent_id, link.participants_json],
            )?;
            let job = receiver_cut(conn, id, false)?.ok_or_else(|| index_error("missing new restore takeover"))?;
            Ok((job, link.clone()))
        })
    }
}

#[cfg(test)]
mod tests;
