//! The previous released program on the database of this one, as after an update
//! that was undone. `ck upgrade --undo` leaves the database as it is while
//! [`RELEASE_STORE_FORMAT`] stays the same.

use crate::{EngramStore, MIGRATIONS, RELEASE_STORE_FORMAT};
use rusqlite::{types::Value, Connection, ToSql};

/// New tables and indexes that the previous program can live with, each with the
/// reason. A new table is rarely harmless: that program refuses to delete the
/// backups of a database with a table it doesn't know, or empties the table if it
/// has a `session_ref` column. Leaving the account empties every table it doesn't
/// know. A unique index can refuse the rows that it writes.
const HARMLESS_NEW_OBJECTS: &[(&str, &str)] = &[
    ("backup_pause_proof", PROOF),
    ("deleted_restore_points_proof", PROOF),
    ("project_file_machines_proof", PROOF),
    ("recovery_code_record_proof", PROOF),
    ("session_container_deletion_numbers_proof", PROOF),
    ("session_fragment_checkpoints_proof", PROOF),
    ("session_fragment_move_records_proof", PROOF),
    (
        "session_cloud_tails",
        "Older writers ignore these notes and back up the log in the ordinary container. Backup wipe can clear the notes by session.",
    ),
    (
        "session_journal_observations",
        "Older readers never act on journal observations; clearing the table by session safely restarts the missing-object wait.",
    ),
    (
        "session_journal_losses",
        "Loss reports are separate from the log and stream offsets; an older program can keep writing and wipe its cloud records by session.",
    ),
    (
        "session_cut_owners",
        "Older programs ignore owners. Backup wipe can clear this table by its session_ref column; \
         surviving handoff marks then stay closed.",
    ),
];

const PROOF: &str = "only a repair reads it, SQLite keeps it up to date for every program, and it \
                     isn't unique, so it refuses no row";

/// SQL and its values.
type Statement = (&'static str, &'static [&'static dyn ToSql]);

/// The SQL with which the previous released program (commit `71dab732`) reads and
/// writes the tables that have been changed since, by table. After a release, or for a further table, copy
/// the statements from that release's source again: a statement that names no
/// columns fails as soon as its table has a new one.
///
/// They run in this order. `?1` and so on are the values beside them.
const PREVIOUS_RELEASE: &[(&str, &[Statement])] = &[
    (
        "project_file_baselines",
        &[
            (
                "INSERT INTO project_file_baselines(target_root,relative_path,digest,copies,
                    computer,source_path,generation,brought_at_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(target_root,relative_path) DO UPDATE SET
                    digest=excluded.digest,copies=excluded.copies,computer=excluded.computer,
                    source_path=excluded.source_path,generation=excluded.generation,
                    brought_at_ms=excluded.brought_at_ms",
                &[&"/a", &"x", &[1u8; 32], &"{}", &ID, &"/b", &1, &1],
            ),
            (
                "UPDATE project_file_baselines SET copies=?3
                     WHERE target_root=?1 AND relative_path=?2",
                &[&"/a", &"x", &"{\"copy\":[]}"],
            ),
        ],
    ),
    (
        "project_file_machines",
        &[
            (
                "INSERT INTO project_file_machines(target_root,computer,machine)
                     VALUES(?1,?2,?3)
                     ON CONFLICT(target_root,computer) DO UPDATE SET machine=excluded.machine",
                &[&"/a", &ID, &"machine"],
            ),
            (
                "SELECT relative_path,digest,copies,computer,machine FROM project_file_baselines
                 LEFT JOIN project_file_machines USING(target_root,computer)
                 WHERE target_root=?",
                &[&"/a"],
            ),
        ],
    ),
    (
        "restore_journal",
        &[
            (
                "INSERT INTO restore_run_details(restore_id,detail_blob) VALUES(?1,?2)",
                &[&ID, &[1u8; 3]],
            ),
            (
                "INSERT INTO restore_journal(restore_id,entry_id,state,detail_blob,updated_at)
                 VALUES(?1,?2,?3,?4,unixepoch())
                 ON CONFLICT(restore_id,entry_id) DO UPDATE SET
                   state=excluded.state,
                   detail_blob=COALESCE(excluded.detail_blob,restore_journal.detail_blob),
                   updated_at=excluded.updated_at",
                &[&ID, &"entry", &"prepared", &[2u8; 3]],
            ),
            (
                "SELECT EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1)",
                &[&ID],
            ),
            (
                "UPDATE restore_run_details SET detail_blob=?2,plan_recorded=1
                 WHERE restore_id=?1 AND plan_recorded=0
                 AND EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1)
                 AND NOT EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1 AND state!='prepared')",
                &[&ID, &[3u8; 3]],
            ),
            (
                "INSERT INTO restore_journal (restore_id, entry_id, state, detail_blob, updated_at)
                 VALUES (?1, ?2, ?3, ?4, unixepoch())
                 ON CONFLICT(restore_id, entry_id) DO UPDATE SET
                   state = excluded.state,
                   detail_blob = excluded.detail_blob,
                   updated_at = excluded.updated_at",
                &[&ID, &"entry", &"installing", &[4u8; 3]],
            ),
            (
                "SELECT entry_id, state, detail_blob FROM restore_journal
                 WHERE restore_id = ?1 ORDER BY entry_id",
                &[&ID],
            ),
            (
                "SELECT DISTINCT restore_id FROM restore_journal
                     WHERE state IN ('installing','installed','validated_offline','committed')
                     ORDER BY restore_id",
                &[],
            ),
            (
                "SELECT COUNT(DISTINCT restore_id) FROM restore_journal
             WHERE state IN ('prepared', 'installing', 'installed', 'validated_offline', 'seeded')",
                &[],
            ),
            // Not from that program. The two databases compared here are written at
            // different moments.
            ("UPDATE restore_journal SET updated_at=1", &[]),
            (
                "SELECT restore_id, state, MAX(updated_at) FROM restore_journal
                     GROUP BY restore_id, state ORDER BY restore_id",
                &[],
            ),
            (
                "DELETE FROM restore_journal WHERE restore_id IN (
                             SELECT restore_id FROM restore_journal
                             WHERE state NOT IN ('committed','rolled_back'))",
                &[],
            ),
            (
                "DELETE FROM restore_run_details
                         WHERE restore_id NOT IN (SELECT restore_id FROM restore_journal)",
                &[],
            ),
            (
                "INSERT INTO restore_journal(restore_id,entry_id,state,detail_blob,updated_at)
                 VALUES(?1,?2,?3,?4,unixepoch())
                 ON CONFLICT(restore_id,entry_id) DO UPDATE SET
                   state=excluded.state,
                   detail_blob=COALESCE(excluded.detail_blob,restore_journal.detail_blob),
                   updated_at=excluded.updated_at",
                &[&ID, &"entry", &"committed", &[2u8; 3]],
            ),
            ("DELETE FROM restore_journal WHERE restore_id = ?1", &[&ID]),
        ],
    ),
    (
        "backup_wipe_journal",
        &[
            (
                "INSERT INTO backup_wipe_journal(id,account_id,record_wire,phase) VALUES(1,?1,?2,?4) ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id,record_wire=excluded.record_wire,phase=excluded.phase,result_json=NULL WHERE ?3 AND backup_wipe_journal.phase='complete' AND backup_wipe_journal.account_id=excluded.account_id",
                &[&ID, &NOTHING, &true, &"joining"],
            ),
            (
                "SELECT EXISTS(SELECT 1 FROM backup_wipe_journal WHERE phase<>'complete')",
                &[],
            ),
            (
                "UPDATE backup_wipe_journal SET record_wire=?1,phase='cloud_complete' WHERE id=1 AND account_id=?2 AND phase='joining'",
                &[&[5u8; 3], &ID],
            ),
            (
                "UPDATE backup_wipe_journal SET phase='local_cleared' WHERE id=1 AND account_id=?1 AND record_wire=?2 AND phase='cloud_complete'",
                &[&ID, &[5u8; 3]],
            ),
            (
                "UPDATE backup_wipe_journal SET phase=?1,result_json=?2 WHERE id=1 AND account_id=?3 AND record_wire=?4 AND phase=?5",
                &[&"complete", &"{}", &ID, &[5u8; 3], &"local_cleared"],
            ),
            (
                "INSERT INTO backup_wipe_journal(id,account_id,record_wire,phase,result_json)
                 VALUES(1,?1,?2,'complete',?3)
                 ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id,
                     record_wire=excluded.record_wire,result_json=excluded.result_json
                 WHERE backup_wipe_journal.record_wire<>excluded.record_wire",
                &[&ID, &[6u8; 3], &"{}"],
            ),
            (
                "SELECT account_id,record_wire,phase,result_json FROM backup_wipe_journal WHERE id=1",
                &[],
            ),
        ],
    ),
    (
        "generation_seq_watermark",
        &[
            (
                "UPDATE generation_seq_watermark SET adopted_credit_wipe_account=?1,adopted_credit_wipe_at_ms=?2
         WHERE id=1 AND NOT EXISTS(SELECT 1 FROM backup_wipe_journal WHERE phase<>'complete')
         AND (adopted_credit_wipe_account IS NOT ?1 OR adopted_credit_wipe_at_ms<?2)",
                &[&ID, &7],
            ),
            (
                "SELECT adopted_credit_wipe_at_ms FROM generation_seq_watermark WHERE id=1 AND adopted_credit_wipe_account=?",
                &[&ID],
            ),
            (
                "UPDATE generation_seq_watermark SET reserved_through = ?1 WHERE id = 1",
                &[&4],
            ),
            (
                "SELECT reserved_through FROM generation_seq_watermark WHERE id = 1",
                &[],
            ),
            (
                "UPDATE generation_seq_watermark SET captured_through=MAX(captured_through,?1) WHERE id=1",
                &[&4],
            ),
            (
                "SELECT NULLIF(captured_through,0) FROM generation_seq_watermark WHERE id=1",
                &[],
            ),
            (
                "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
                &[],
            ),
            (
                "UPDATE generation_seq_watermark SET reserved_through=0, captured_through=0 WHERE id=1",
                &[],
            ),
            ("DELETE FROM \"generation_seq_watermark\"", &[]),
            (
                "INSERT INTO generation_seq_watermark(id,reserved_through,enrollment_generation) VALUES(1,0,?1)
                     ON CONFLICT(id) DO UPDATE SET reserved_through=0,enrollment_generation=excluded.enrollment_generation",
                &[&3],
            ),
        ],
    ),
];

const ID: [u8; 16] = [3; 16];
const NOTHING: [u8; 0] = [];

fn added() -> impl Iterator<Item = &'static cortexkit_store::Migration> {
    MIGRATIONS
        .iter()
        .filter(|migration| migration.version > RELEASE_STORE_FORMAT)
}

/// Each statement of a migration, without its comments. A trigger falls into
/// pieces here, and none of them is accepted.
fn statements(sql: &str) -> Vec<String> {
    let sql: String = sql
        .lines()
        .map(|line| line.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    sql.split(';')
        .map(|statement| statement.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|statement| !statement.is_empty())
        .collect()
}

/// The table to which this statement adds a column, or `None` for a new table or
/// index. The error says why the previous program can't work with the result.
fn suits_the_previous_program(
    statement: &str,
    harmless: &[(&str, &str)],
) -> Result<Option<String>, String> {
    let words: Vec<&str> = statement.split(' ').collect();
    let upper: Vec<String> = words.iter().map(|word| word.to_uppercase()).collect();
    let upper: Vec<&str> = upper.iter().map(String::as_str).collect();
    let new_name = match upper[..] {
        ["ALTER", "TABLE", _, "ADD", "COLUMN", _, ..] => {
            return adds_harmless_column(&words[5..]).map(|()| Some(words[2].to_owned()))
        }
        ["CREATE", "TABLE" | "INDEX", "IF", "NOT", "EXISTS", ..] => words.get(5),
        ["CREATE", "UNIQUE", "INDEX", "IF", "NOT", "EXISTS", ..] => words.get(6),
        ["CREATE", "TABLE" | "INDEX", ..] => words.get(2),
        ["CREATE", "UNIQUE", "INDEX", ..] => words.get(3),
        _ => return Err("it is neither a new column nor a new table or index".into()),
    };
    let new_name = new_name
        .and_then(|name| name.split('(').next())
        .unwrap_or_default();
    match harmless.iter().find(|(name, _)| *name == new_name) {
        Some((_, reason)) if !reason.is_empty() => Ok(None),
        _ => Err(format!(
            "`{new_name}` isn't in HARMLESS_NEW_OBJECTS with a reason"
        )),
    }
}

/// `column` is the name and the definition of a new column.
fn adds_harmless_column(column: &[&str]) -> Result<(), String> {
    let definition = column[1..].join(" ").to_uppercase();
    if column[0].eq_ignore_ascii_case("session_ref") {
        return Err("a backup wipe empties every table with a column of this name".into());
    }
    if definition.contains("REFERENCES") {
        return Err("a reference can refuse the previous program's deletions".into());
    }
    if definition.contains("GENERATED") || definition.contains(" AS (") {
        return Err("a computed column can refuse the previous program's rows".into());
    }
    // SQLite knows best which default a definition has and whether it passes its own
    // checks: with a row from before the column, and with one that doesn't name it.
    // A check that looks at another column fails here, because there is none like it.
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE t(row_id INTEGER); INSERT INTO t(row_id) VALUES(1);")
        .unwrap();
    conn.execute_batch(&format!(
        "ALTER TABLE t ADD COLUMN {}; INSERT INTO t(row_id) VALUES(2); UPDATE t SET row_id=3;",
        column.join(" ")
    ))
    .map_err(|error| format!("a row that doesn't name the column is refused: {error}"))
}

#[test]
fn migrations_after_the_declared_format_suit_the_previous_release() {
    assert!(
        MIGRATIONS
            .iter()
            .any(|migration| migration.version == RELEASE_STORE_FORMAT),
        "RELEASE_STORE_FORMAT must be the version of a migration"
    );
    for migration in added() {
        for statement in statements(migration.statements) {
            let version = migration.version;
            let table = suits_the_previous_program(&statement, HARMLESS_NEW_OBJECTS)
                .unwrap_or_else(|why| {
                    panic!(
                        "the previous released program may not be able to use the database after \
                         migration {version}, because {why}:\n    {statement}\n\
                         Make the migration only add what that program can ignore, or set \
                         RELEASE_STORE_FORMAT to {version}. Then `ck upgrade` copies the database \
                         before the update, and undoing it puts the copy back."
                    )
                });
            if let Some(table) = table {
                assert!(
                    PREVIOUS_RELEASE.iter().any(|(known, _)| *known == table),
                    "migration {version} changes `{table}`: copy the previous release's \
                     statements on it into PREVIOUS_RELEASE, or set RELEASE_STORE_FORMAT to \
                     {version}"
                );
            }
        }
    }
}

#[test]
fn a_migration_that_the_previous_release_cant_live_with_is_recognized() {
    let harmless = [("notes", "only this program reads it"), ("empty", "")];
    let check = |sql: &str| {
        let [statement] = &statements(sql)[..] else {
            panic!("not one statement: {sql}");
        };
        suits_the_previous_program(statement, &harmless)
    };
    for column in [
        "a TEXT",
        "a INTEGER NOT NULL DEFAULT 0 CHECK(a>=0)",
        "a INTEGER CHECK(a>=0) -- why",
        "a BLOB CHECK(length(a) = 16)",
    ] {
        assert_eq!(
            check(&format!("alter table t\n  add column {column}")),
            Ok(Some("t".into())),
            "{column}"
        );
    }
    for sql in [
        "CREATE TABLE notes(a TEXT)",
        "CREATE TABLE IF NOT EXISTS notes (a TEXT)",
        "CREATE UNIQUE INDEX notes ON t(a)",
    ] {
        assert_eq!(check(sql), Ok(None), "{sql}");
    }
    for sql in [
        "ALTER TABLE t ADD COLUMN a INTEGER NOT NULL",
        "ALTER TABLE t ADD COLUMN a INTEGER NOT NULL DEFAULT 0 CHECK(a>0)",
        "ALTER TABLE t ADD COLUMN a INTEGER CHECK(a IS NOT NULL)",
        "ALTER TABLE t ADD COLUMN a INTEGER CHECK((a IS NULL)=(state<>'done'))",
        "ALTER TABLE t ADD COLUMN a BLOB REFERENCES other(id)",
        "ALTER TABLE t ADD COLUMN a INTEGER GENERATED ALWAYS AS (1)",
        "ALTER TABLE t ADD COLUMN session_ref BLOB",
        "ALTER TABLE t DROP COLUMN a",
        "ALTER TABLE t RENAME TO u",
        "CREATE TABLE other(a TEXT)",
        "CREATE TABLE empty(a TEXT)",
        "CREATE INDEX other ON t(a)",
        "DROP TABLE t",
        "UPDATE t SET a=1",
        "DELETE FROM t",
        "INSERT INTO t(a) VALUES(1)",
    ] {
        check(sql).expect_err(sql);
    }
    let trigger = "CREATE TRIGGER g AFTER INSERT ON t BEGIN DELETE FROM u; END;";
    for part in statements(trigger) {
        suits_the_previous_program(&part, &harmless).expect_err(&part);
    }
}

/// What the previous program reads, and how many rows each of its writes changes.
fn run_previous_release(store: &EngramStore) -> Vec<String> {
    let mut answers = Vec::new();
    for (table, statements) in PREVIOUS_RELEASE {
        for (sql, values) in *statements {
            let answer = store
                .inner
                .with_conn_fenced(|conn| {
                    let mut statement = conn.prepare(sql)?;
                    let columns = statement.column_count();
                    if columns == 0 {
                        return statement.execute(*values).map(|rows| {
                            assert!(rows > 0, "changes nothing: {sql}");
                            rows.to_string()
                        });
                    }
                    let rows = statement
                        .query_map(*values, |row| {
                            (0..columns)
                                .map(|column| row.get::<_, Value>(column))
                                .collect::<Result<Vec<_>, _>>()
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    assert!(!rows.is_empty(), "finds nothing: {sql}");
                    Ok(format!("{rows:?}"))
                })
                .unwrap_or_else(|error| panic!("{table}: {error}\n{sql}"));
            answers.push(format!("{sql}\n{answer}"));
        }
    }
    answers
}

#[test]
fn the_previous_release_reads_and_writes_the_newest_database_as_its_own() {
    let declared = &MIGRATIONS
        [..MIGRATIONS.partition_point(|migration| migration.version <= RELEASE_STORE_FORMAT)];
    let answers = [false, true].map(|is_updated| {
        let dir = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&dir);
        let mut store = EngramStore::open_with_chain(&descriptor, declared).unwrap();
        // Rows of the old program from before the update.
        run_previous_release(&store);
        if is_updated {
            drop(store);
            drop(EngramStore::open(&descriptor).unwrap());
            store = EngramStore::open_with_chain(&descriptor, declared).unwrap();
            assert_eq!(
                store.schema_head().unwrap(),
                EngramStore::binary_schema_head()
            );
        }
        let answers = run_previous_release(&store);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
        answers
    });
    assert_eq!(answers[0], answers[1]);
}

#[test]
fn the_previous_release_reads_and_writes_the_repaired_database() {
    use crate::repair::{repair_store, Circumstances, StoreRepair};
    use cortexkit_store::repair::kit::{Damager, PageUse};

    let declared = &MIGRATIONS
        [..MIGRATIONS.partition_point(|migration| migration.version <= RELEASE_STORE_FORMAT)];
    let answers = [false, true].map(|damage| {
        let dir = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&dir);
        let old = EngramStore::open_with_chain(&descriptor, declared).unwrap();
        run_previous_release(&old);
        drop(old);
        let current = EngramStore::open(&descriptor).unwrap();
        current
            .append_session_local_record(ID, "reserved:a", 0, 4, |offset| {
                engram_core::session_index::encode_record_frame("reserved:a", offset, b"chat")
                    .map_err(|error| error.to_string())
            })
            .unwrap();
        drop(current);
        if damage {
            let mut pages = Damager::new(&dir.join("store.db"), 1).unwrap();
            let page = pages
                .any_page_of("session_generation_record_index_stream", PageUse::Leaf)
                .unwrap();
            pages.zeros(page).unwrap();
            let end = repair_store(&descriptor, Circumstances::default(), &mut |_| {}).unwrap();
            assert!(
                matches!(
                    end,
                    StoreRepair::Repaired {
                        is_anything_missing: false,
                        ..
                    }
                ),
                "{end:?}"
            );
        }
        let old = EngramStore::open_with_chain(&descriptor, declared).unwrap();
        let answers = run_previous_release(&old);
        drop(old);
        std::fs::remove_dir_all(dir).unwrap();
        answers
    });
    assert_eq!(answers[0], answers[1]);
}

#[test]
fn tables_added_after_the_release_format_do_not_block_the_old_backup_wipe() {
    use crate::{has_session_ref_column, module_tables};

    let dir = crate::tests::store_dir();
    let descriptor = crate::tests::descriptor_at(&dir);
    let declared = &MIGRATIONS
        [..MIGRATIONS.partition_point(|migration| migration.version <= RELEASE_STORE_FORMAT)];
    let old = EngramStore::open_with_chain(&descriptor, declared).unwrap();
    let known = old.inner.with_conn(module_tables).unwrap();
    drop(old);
    let current = EngramStore::open(&descriptor).unwrap();
    current
        .inner
        .with_conn(|conn| {
            for table in module_tables(conn)? {
                if !known.contains(&table) {
                    assert!(
                        has_session_ref_column(conn, &table)?,
                        "the old wipe refuses {table}"
                    );
                }
            }
            Ok(())
        })
        .unwrap();
    drop(current);
    std::fs::remove_dir_all(dir).unwrap();
}
