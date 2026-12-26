use super::{
    get_optional_unsigned, get_unsigned, sql_u64, EngramStore, EngramStoreError, Migration,
};
use rusqlite::{
    params,
    types::{Type, ValueRef},
    Connection,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// These rows describe files in the local folders, which neither unenroll nor
/// a backup wipe removes. Dropping the baseline would reinterpret a local
/// edit or deletion on the next bring as if the folder had never been merged.
pub(super) const LOCAL_TABLES: [&str; 4] = [
    "project_file_baselines",
    "project_file_machines",
    "project_file_sources",
    "project_file_log",
];
const LOG_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const LOG_LIMIT: i64 = 1000;

pub(super) const MIGRATION: Migration = Migration {
    version: 81,
    statements: "
        CREATE TABLE project_file_baselines (
            target_root TEXT NOT NULL,
            relative_path TEXT NOT NULL,
            digest BLOB CHECK(length(digest) = 32),
            copies TEXT NOT NULL,
            computer BLOB NOT NULL CHECK(length(computer) = 16),
            source_path TEXT NOT NULL,
            generation INTEGER NOT NULL CHECK(generation > 0),
            brought_at_ms INTEGER NOT NULL CHECK(brought_at_ms >= 0),
            PRIMARY KEY(target_root, relative_path)
        ) WITHOUT ROWID;
        CREATE TABLE project_file_sources (
            target_root TEXT PRIMARY KEY NOT NULL,
            project_id TEXT NOT NULL,
            computer BLOB NOT NULL CHECK(length(computer) = 16),
            machine TEXT,
            name TEXT,
            source_path TEXT NOT NULL,
            generation INTEGER NOT NULL CHECK(generation > 0),
            brought_at_ms INTEGER NOT NULL CHECK(brought_at_ms >= 0),
            outcome TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX project_file_sources_by_project ON project_file_sources(project_id, target_root);
        CREATE TABLE project_file_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            at_ms INTEGER NOT NULL CHECK(at_ms >= 0),
            event TEXT NOT NULL
        );
    ",
};

/// A computer that gets back into the backup has a new id and is still the same
/// machine. The table is separate because the program before it adds baselines
/// without naming their columns, which a further column would break after a
/// downgrade.
pub(super) const MACHINE_MIGRATION: Migration = Migration {
    version: 86,
    statements: "
        CREATE TABLE project_file_machines (
            target_root TEXT NOT NULL,
            computer BLOB NOT NULL CHECK(length(computer) = 16),
            machine TEXT NOT NULL,
            PRIMARY KEY(target_root, computer)
        ) WITHOUT ROWID;
    ",
};

/// `copy_sources` holds which computer each conflict copy came from, as a JSON
/// object from the copy's path to the computer and the copy's digest. Copies
/// recorded before this column have no entry. The digest shows after a downgrade
/// which copies the program before it replaced: their computer is then unknown.
///
/// `expiry_seen_at` is when a look first found that the originals kept by a
/// restore had expired; see `EngramStore::set_restore_expiry_seen`.
///
/// `credit_noted_act` is the act of a recorded backup wipe before which this
/// computer had noted every deletion for lack of credit; see
/// `EngramStore::prepare_backup_wipe`. The program before this column records a
/// wipe without noting any and leaves an older value alone. So this holds the act
/// itself, which then isn't the recorded one.
///
/// `shared_machine` is a machine id that two computers on the account had at the
/// same time, as after copying a disk; see
/// `EngramStore::note_shared_project_machines`. The program before this column can
/// give a row another machine id. So this holds the id itself, too.
///
/// `backups_after_wipe` is the newest wipe that this computer had dealt with before
/// the newest uploaded backup of this database; see
/// `EngramStore::note_backups_after_wipe`. It is missing until a program that knows
/// it has uploaded one, and 0 if there was no wipe.
///
/// These are columns, not tables, because the program before them names the
/// columns it writes, but refuses to delete the backups of a store that has a
/// table it doesn't know.
pub(super) const KEPT_FILES_MIGRATION: Migration = Migration {
    version: 92,
    statements: "
        ALTER TABLE project_file_baselines ADD COLUMN copy_sources TEXT;
        ALTER TABLE restore_journal ADD COLUMN expiry_seen_at INTEGER;
        ALTER TABLE backup_wipe_journal ADD COLUMN credit_noted_act BLOB;
        ALTER TABLE project_file_machines ADD COLUMN shared_machine TEXT;
        ALTER TABLE generation_seq_watermark ADD COLUMN backups_after_wipe INTEGER
            CHECK(backups_after_wipe>=0);
    ",
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileBaseline {
    /// The content the last bring left at this path, and the computer it came
    /// from.
    pub digest: Option<[u8; 32]>,
    pub computer: Option<[u8; 16]>,
    /// The folder on that computer.
    pub source_path: Option<String>,
    pub copies: BTreeMap<String, [u8; 32]>,
    /// The one computer each of these copies came from. A copy that is missing
    /// here came from several computers or from an unknown one.
    pub copy_computers: BTreeMap<String, [u8; 16]>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProjectFileSource {
    pub target_root: String,
    pub project_id: String,
    pub computer: [u8; 16],
    pub machine: Option<String>,
    pub name: Option<String>,
    pub path: String,
    pub generation: u64,
    pub brought_at_ms: u64,
    pub outcome: Value,
}

impl EngramStore {
    pub fn project_file_baselines(
        &self,
        root: &str,
    ) -> Result<BTreeMap<String, FileBaseline>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let mut query = conn.prepare(
                "SELECT relative_path,digest,copies,computer,copy_sources,source_path
                 FROM project_file_baselines WHERE target_root=?",
            )?;
            let rows = query.query_map([root], |row| {
                let copies: BTreeMap<String, [u8; 32]> = json_column(row, 2)?;
                let sources: BTreeMap<String, CopySource> = match row.get_ref(4)? {
                    ValueRef::Null => BTreeMap::new(),
                    _ => json_column(row, 4)?,
                };
                let copy_computers = sources
                    .into_iter()
                    .filter(|(path, (_, digest))| copies.get(path) == Some(digest))
                    .map(|(path, (computer, _))| (path, computer))
                    .collect();
                let baseline = FileBaseline {
                    digest: row.get(1)?,
                    computer: row.get(3)?,
                    source_path: row.get(5)?,
                    copies,
                    copy_computers,
                };
                Ok((row.get(0)?, baseline))
            })?;
            rows.collect()
        })
    }

    /// The machine id of each computer that brought files into this folder, if
    /// it had published one. It includes computers that only left copies.
    pub fn project_file_machines(
        &self,
        root: &str,
    ) -> Result<BTreeMap<[u8; 16], String>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let mut query = conn.prepare(
                "SELECT computer,machine FROM project_file_machines WHERE target_root=?",
            )?;
            let rows = query.query_map([root], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        })
    }

    /// Remember that each of these machine ids belongs to two computers now. Only
    /// those that brought files into a folder here matter: nobody can say later
    /// which of the two had an id that is off the account's list by then. `source`
    /// is about to bring files, so it counts already.
    pub fn note_shared_project_machines(
        &self,
        source: &ProjectFileSource,
        machines: &BTreeSet<&str>,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if let Some(machine) = &source.machine {
                note_machine(conn, source, machine)?;
            }
            for machine in machines {
                conn.execute(
                    "UPDATE project_file_machines SET shared_machine=machine
                     WHERE machine=?1 AND shared_machine IS NOT ?1",
                    [machine],
                )?;
            }
            Ok(())
        })
    }

    /// Whether two computers had this machine id during a bring, into any folder.
    pub fn project_machine_was_shared(&self, machine: &str) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM project_file_machines WHERE shared_machine=?)",
                [machine],
                |row| row.get(0),
            )
        })
    }

    /// Record a file after a bring from `source`. If its baseline came from
    /// another computer, this bring only added a conflict copy, and the
    /// baseline keeps naming that computer. Otherwise the next bring from
    /// `source` would take the file for its own and replace it.
    pub fn record_project_file(
        &self,
        source: &ProjectFileSource,
        path: &str,
        file: &FileBaseline,
    ) -> Result<(), EngramStoreError> {
        let generation = sql_u64(source.generation)?;
        let at = sql_u64(source.brought_at_ms)?;
        let copy_sources: BTreeMap<&str, CopySource> = file
            .copies
            .iter()
            .filter_map(|(path, digest)| {
                let computer = file.copy_computers.get(path)?;
                Some((path.as_str(), (*computer, *digest)))
            })
            .collect();
        let invalid = |error: serde_json::Error| EngramStoreError::InvalidData(error.to_string());
        let copy_sources = serde_json::to_string(&copy_sources).map_err(invalid)?;
        let copies = serde_json::to_string(&file.copies).map_err(invalid)?;
        self.with_conn_fenced(|conn| {
            // Also for a computer that only leaves a copy, so that it can find
            // the copy again under a new id.
            if let Some(machine) = &source.machine {
                note_machine(conn, source, machine)?;
            }
            if file
                .computer
                .is_some_and(|computer| computer != source.computer)
            {
                conn.execute(
                    "UPDATE project_file_baselines SET copies=?3,copy_sources=?4
                     WHERE target_root=?1 AND relative_path=?2",
                    params![source.target_root, path, copies, copy_sources],
                )?;
                return Ok(());
            }
            conn.execute(
                "INSERT INTO project_file_baselines(target_root,relative_path,digest,copies,
                    computer,source_path,generation,brought_at_ms,copy_sources)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(target_root,relative_path) DO UPDATE SET
                    digest=excluded.digest,copies=excluded.copies,computer=excluded.computer,
                    source_path=excluded.source_path,generation=excluded.generation,
                    brought_at_ms=excluded.brought_at_ms,copy_sources=excluded.copy_sources",
                params![
                    source.target_root,
                    path,
                    file.digest,
                    copies,
                    source.computer,
                    source.path,
                    generation,
                    at,
                    copy_sources
                ],
            )?;
            Ok(())
        })
    }

    pub fn project_file_sources(
        &self,
        project: &str,
    ) -> Result<Vec<ProjectFileSource>, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let mut query = conn.prepare(
                "SELECT target_root,computer,machine,name,source_path,generation,brought_at_ms,outcome
                 FROM project_file_sources WHERE project_id=? ORDER BY target_root",
            )?;
            let rows = query.query_map([project], |row| {
                Ok(ProjectFileSource {
                    target_root: row.get(0)?,
                    project_id: project.into(),
                    computer: row.get(1)?,
                    machine: row.get(2)?,
                    name: row.get(3)?,
                    path: row.get(4)?,
                    generation: get_unsigned(row, 5)?,
                    brought_at_ms: get_unsigned(row, 6)?,
                    outcome: json_column(row, 7)?,
                })
            })?;
            rows.collect()
        })
    }

    /// Omitted cursor opens at the current head; an explicit cursor can replay.
    /// A cursor beyond the head comes from a database that has been replaced by
    /// an earlier copy since. The numbers up to it are given out again, so the
    /// reader has missed events and goes on from the head. That can't be seen any
    /// more once the new numbers have passed the cursor.
    pub fn project_file_events(
        &self,
        after: Option<u64>,
        now: u64,
    ) -> Result<ProjectFileEvents, EngramStoreError> {
        let floor = sql_u64(now.saturating_sub(LOG_AGE_MS))?;
        self.with_conn_fenced(|conn| {
            let head = conn.query_row(
                "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='project_file_log'), 0)",
                [], |row| get_unsigned(row, 0),
            )?;
            let is_ahead = after.is_some_and(|after| after > head);
            let after = after.unwrap_or(head).min(head);
            let oldest = conn.query_row(
                "SELECT MIN(seq) FROM project_file_log WHERE at_ms >= ?1",
                params![floor], |row| get_optional_unsigned::<u64>(row, 0),
            )?.unwrap_or_else(|| head.saturating_add(1));
            let mut query = conn.prepare(
                "SELECT seq,event FROM project_file_log WHERE seq > ?1 AND at_ms >= ?2 ORDER BY seq",
            )?;
            let rows = query.query_map(params![sql_u64(after)?, floor], |row| {
                let mut event: Value = json_column(row, 1)?;
                event["seq"] = json!(get_unsigned::<u64>(row, 0)?);
                Ok(event)
            })?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(ProjectFileEvents { head, gap: is_ahead || after.saturating_add(1) < oldest, rows })
        })
    }
}

fn note_machine(
    conn: &Connection,
    source: &ProjectFileSource,
    machine: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO project_file_machines(target_root,computer,machine)
         VALUES(?1,?2,?3)
         ON CONFLICT(target_root,computer) DO UPDATE SET machine=excluded.machine",
        params![source.target_root, source.computer, machine],
    )
}

/// The computer a conflict copy came from, and the copy's digest.
type CopySource = ([u8; 16], [u8; 32]);

fn json_column<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<T> {
    let text: String = row.get(index)?;
    serde_json::from_str(&text).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

pub struct ProjectFileEvents {
    pub head: u64,
    pub gap: bool,
    pub rows: Vec<Value>,
}

pub(super) fn record_source(
    conn: &Connection,
    source: &ProjectFileSource,
) -> Result<(), EngramStoreError> {
    let generation = sql_u64(source.generation)?;
    let at = sql_u64(source.brought_at_ms)?;
    let outcome = source.outcome.to_string();
    conn.execute(
        "INSERT INTO project_file_sources(target_root,project_id,computer,machine,name,
            source_path,generation,brought_at_ms,outcome)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(target_root) DO UPDATE SET project_id=excluded.project_id,
            computer=excluded.computer,machine=excluded.machine,name=excluded.name,
            source_path=excluded.source_path,generation=excluded.generation,
            brought_at_ms=excluded.brought_at_ms,outcome=excluded.outcome",
        params![
            source.target_root,
            source.project_id,
            source.computer,
            source.machine,
            source.name,
            source.path,
            generation,
            at,
            outcome
        ],
    )?;
    let computer = source
        .computer
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let event = json!({"projectId":source.project_id,"targetRoot":source.target_root,"generation":source.generation,
        "from":{"computer":computer,"machine":source.machine,"name":source.name},
        "conflicts":source.outcome["conflicts"]["count"], "newFiles":source.outcome["newFiles"],
        "updated":source.outcome["updated"],"at":source.brought_at_ms});
    conn.execute(
        "INSERT INTO project_file_log(at_ms,event) VALUES(?1,?2)",
        params![at, event.to_string()],
    )?;
    conn.execute(
        "DELETE FROM project_file_log WHERE at_ms < ?1 OR seq < (
            SELECT seq FROM project_file_log ORDER BY seq DESC LIMIT 1 OFFSET ?2
        )",
        params![
            sql_u64(source.brought_at_ms.saturating_sub(LOG_AGE_MS))?,
            LOG_LIMIT - 1
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_files_log_is_bounded_and_local_provenance_survives_wipe_and_unenroll() {
        let dir = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&dir);
        let store = EngramStore::open(&descriptor).unwrap();
        let account = [5; 16];
        let mut source = ProjectFileSource {
            target_root: "/project".into(),
            project_id: "project".into(),
            computer: [3; 16],
            machine: Some("0123456789abcdef0123456789abcdef".into()),
            name: Some("Desktop".into()),
            path: "/other".into(),
            generation: 1,
            brought_at_ms: LOG_AGE_MS,
            outcome: json!({"at":LOG_AGE_MS,"conflicts":{"count":1,"items":[{"path":"x","copy":"x.from-Desktop"}]},"newFiles":2,"updated":3}),
        };
        let baseline = FileBaseline {
            digest: Some([9; 32]),
            computer: Some(source.computer),
            source_path: Some(source.path.clone()),
            copies: [("x.from-Desktop".into(), [7; 32])].into(),
            copy_computers: [("x.from-Desktop".into(), source.computer)].into(),
        };
        store.record_project_file(&source, "x", &baseline).unwrap();
        store
            .with_backup_app_write(account, |write| {
                for rank in 1..=1002 {
                    source.generation = rank;
                    write.record_project_file_source(&source)?;
                }
                Ok(())
            })
            .unwrap();
        let replay = store.project_file_events(Some(0), LOG_AGE_MS).unwrap();
        assert!(replay.gap);
        assert_eq!(replay.head, 1002);
        assert_eq!(replay.rows.len(), 1000);
        assert_eq!(replay.rows[0]["seq"], 3);
        assert_eq!(replay.rows[0]["generation"], 3);
        assert_eq!(replay.rows[0]["conflicts"], 1);
        assert!(replay.rows[0]["from"].get("path").is_none());
        let expired = store
            .project_file_events(Some(1001), 2 * LOG_AGE_MS + 1)
            .unwrap();
        assert!(expired.gap && expired.rows.is_empty());
        let events = |after| store.project_file_events(Some(after), LOG_AGE_MS).unwrap();
        assert!(!events(1002).gap);
        let ahead = events(1003);
        assert!(ahead.gap && ahead.rows.is_empty());
        assert_eq!(ahead.head, 1002);

        store
            .adopt_backup_wipe(account, b"signed-wipe", "{}", true, &[])
            .unwrap();
        store.clear_for_unenroll().unwrap();
        assert_eq!(
            store.project_file_machines("/project").unwrap(),
            [(source.computer, source.machine.clone().unwrap())].into()
        );
        assert_eq!(store.project_file_sources("project").unwrap(), &[source]);
        assert_eq!(
            store
                .project_file_baselines("/project")
                .unwrap()
                .remove("x"),
            Some(baseline)
        );
        assert_eq!(
            store
                .project_file_events(Some(1001), LOG_AGE_MS)
                .unwrap()
                .rows[0]["seq"],
            1002
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// One of two computers with the same machine id can leave the account or get
    /// another machine id. What was seen before stays true.
    #[test]
    fn a_machine_id_of_two_computers_is_remembered() {
        let dir = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
        let mut source = ProjectFileSource {
            target_root: "/project".into(),
            project_id: "project".into(),
            computer: [3; 16],
            machine: Some("one".into()),
            name: None,
            path: "/other".into(),
            generation: 1,
            brought_at_ms: 1,
            outcome: json!({}),
        };
        let file = FileBaseline {
            digest: Some([9; 32]),
            computer: Some(source.computer),
            ..FileBaseline::default()
        };
        let was_shared = |machine| store.project_machine_was_shared(machine).unwrap();
        store.record_project_file(&source, "x", &file).unwrap();
        assert!(!was_shared("one"));

        // Another computer brings files, into another folder. Its own machine id
        // belongs to nobody else, and nothing is known about "three" here.
        source.target_root = "/elsewhere".into();
        source.computer = [4; 16];
        source.machine = Some("two".into());
        store
            .note_shared_project_machines(&source, &["one", "three"].into())
            .unwrap();
        assert!(was_shared("one") && !was_shared("two") && !was_shared("three"));

        source.target_root = "/project".into();
        source.computer = [3; 16];
        store.record_project_file(&source, "x", &file).unwrap();
        assert!(was_shared("one") && !was_shared("two"));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The program before `copy_sources` brings files into the same store after
    /// a downgrade.
    #[test]
    fn the_previous_program_brings_files_as_before() {
        let previous = &crate::MIGRATIONS[..crate::MIGRATIONS
            .partition_point(|migration| migration.version < KEPT_FILES_MIGRATION.version)];
        let dir = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&dir);
        let store = EngramStore::open(&descriptor).unwrap();
        let source = ProjectFileSource {
            target_root: "/project".into(),
            project_id: "project".into(),
            computer: [3; 16],
            machine: Some("0123456789abcdef0123456789abcdef".into()),
            name: None,
            path: "/other".into(),
            generation: 1,
            brought_at_ms: 1,
            outcome: json!({}),
        };
        let copies = |digest| BTreeMap::from([("copy".to_owned(), [digest; 32])]);
        let baseline = |digest, copy, from_known_computer| FileBaseline {
            digest: Some([digest; 32]),
            computer: Some(source.computer),
            source_path: Some(source.path.clone()),
            copies: copies(copy),
            copy_computers: BTreeMap::from([("copy".to_owned(), [4; 16])])
                .into_iter()
                .filter(|_| from_known_computer)
                .collect(),
        };
        for path in ["file edited", "copy replaced", "same"] {
            store
                .record_project_file(&source, path, &baseline(1, 7, true))
                .unwrap();
        }
        drop(store);

        let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
        for (path, digest, copy) in [
            ("file edited", 2u8, 7u8),
            ("copy replaced", 1, 8),
            ("new", 2, 7),
        ] {
            old.with_conn_fenced(|conn| {
                // As that program has it.
                conn.execute(
                    "INSERT INTO project_file_baselines(target_root,relative_path,digest,copies,
                        computer,source_path,generation,brought_at_ms)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                     ON CONFLICT(target_root,relative_path) DO UPDATE SET
                        digest=excluded.digest,copies=excluded.copies,computer=excluded.computer,
                        source_path=excluded.source_path,generation=excluded.generation,
                        brought_at_ms=excluded.brought_at_ms",
                    params![
                        "/project",
                        path,
                        [digest; 32],
                        serde_json::to_string(&copies(copy)).unwrap(),
                        source.computer,
                        "/other",
                        2,
                        2
                    ],
                )
            })
            .unwrap();
        }
        drop(old);

        // The previous program doesn't note where a copy came from.
        let store = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            store.project_file_machines("/project").unwrap(),
            [(source.computer, source.machine.clone().unwrap())].into()
        );
        assert_eq!(
            store.project_file_baselines("/project").unwrap(),
            [
                ("file edited", baseline(2, 7, true)),
                ("copy replaced", baseline(1, 8, false)),
                ("new", baseline(2, 7, false)),
                ("same", baseline(1, 7, true)),
            ]
            .map(|(path, baseline)| (path.to_string(), baseline))
            .into()
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
