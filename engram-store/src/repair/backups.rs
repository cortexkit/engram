//! What a loss among the records of backups means.

use std::collections::BTreeSet;

use cortexkit_store::repair::{Missing, RepairRefusal};
use rusqlite::{types::Value, Connection, OptionalExtension};

use super::{
    failed,
    guarded::Settling,
    losses,
    tables::{entry, Group},
    Circumstances, Counts,
};
use crate::{get_unsigned, newest_backup::retire_generation, MIGRATIONS};

/// The repair ended because the record of the newest uploaded backup may be lost and
/// nothing else on this computer knows that backup. The next upload would look like
/// that of a second computer with the same key.
pub const NEWEST_BACKUP_UNKNOWN: &str = "newest_backup_unknown";

const GENERATIONS: &str = "generations";
const ATTEMPTS: &str = "publication_attempts";
const EXCLUSIONS: &str = "publication_replan_exclusions";

/// The cause in the tombstone of a waiting backup that was given up.
const CAUSE: &str = "database_repaired";

/// Half a record of an upload can't be judged, so every waiting backup goes, and the
/// next one is captured anew. That costs an upload and loses nothing. Lost records of
/// uploaded backups stay lost: the list that people see comes from the cloud.
pub(super) fn settle(
    conn: &Connection,
    missing: &[Missing],
    circumstances: &Circumstances,
    settling: &mut Settling,
    counts: &mut Counts,
) -> Result<(), RepairRefusal> {
    let concerned: Vec<&Missing> = missing
        .iter()
        .filter(|one| matches!(entry(&one.table), Some((_, Group::Backup))))
        .collect();
    if concerned.is_empty() {
        return Ok(());
    }
    if let Some(one) = concerned.iter().find(|one| one.table == GENERATIONS) {
        check_newest(conn, one, circumstances)?;
    }
    retire_waiting(conn, settling, counts).map_err(failed)
}

fn check_newest(
    conn: &Connection,
    one: &Missing,
    circumstances: &Circumstances,
) -> Result<(), RepairRefusal> {
    let doubtful = losses::doubtful(conn, one).map_err(failed)?;
    let (gone, known) = uploaded_and_gone(conn, one, &doubtful).map_err(failed)?;
    // An uploaded backup in doubt would also keep the note from bringing back the
    // right one.
    let mut delete = conn
        .prepare("DELETE FROM generations WHERE device_seq=?1 AND published=1")
        .map_err(failed)?;
    for seq in doubtful {
        delete.execute([seq]).map_err(failed)?;
    }
    let left: u64 = conn
        .query_row(
            "SELECT COALESCE(MAX(device_seq),0) FROM generations WHERE published=1",
            [],
            |row| get_unsigned(row, 0),
        )
        .map_err(failed)?;
    let newest_is_there = known && gone.iter().all(|seq| *seq < left);
    let Some(own) = circumstances.enrolled.as_ref().filter(|_| !newest_is_there) else {
        return Ok(());
    };
    let is_covered = circumstances.newest_backup.as_ref().is_some_and(|note| {
        note.computer == *own && note.number >= left && gone.iter().all(|seq| *seq <= note.number)
    });
    if is_covered {
        return Ok(());
    }
    Err(RepairRefusal::new(
        NEWEST_BACKUP_UNKNOWN,
        Some(GENERATIONS),
        "the newest uploaded backup may be lost, and no note beside the database names it",
    ))
}

/// The numbers of lost backups that count as uploaded, and whether these are all. One
/// that an index still knows as waiting isn't among them: it would be given up anyway.
fn uploaded_and_gone(
    conn: &Connection,
    one: &Missing,
    doubtful: &BTreeSet<i64>,
) -> rusqlite::Result<(BTreeSet<u64>, bool)> {
    let waited = |columns: &[(String, Value)]| {
        let mut columns = columns.iter();
        columns.any(|(name, value)| name == "published" && *value == Value::Integer(0))
    };
    let mut gone = BTreeSet::new();
    let mut known = one.exact || one.ranges.is_empty() && one.left_out == 0;
    for row in &one.rows {
        match row.row_number.and_then(|seq| u64::try_from(seq).ok()) {
            Some(seq) if !waited(&row.columns) => {
                gone.insert(seq);
            }
            Some(_) => {}
            None => known = false,
        }
    }
    let unproven = one.unconfirmed.as_ref();
    let flag_is_unproven =
        unproven.is_some_and(|one| one.columns.iter().any(|name| name == "published"));
    let mut is_waiting = conn.prepare("SELECT published=0 FROM generations WHERE device_seq=?1")?;
    for seq in doubtful {
        let other_versions = one
            .disputed
            .iter()
            .filter(|row| row.row_number == Some(*seq))
            .flat_map(|row| [&row.index, &row.unreferenced])
            .flatten();
        let waits = is_waiting.query_row([seq], |row| row.get(0))?
            && !flag_is_unproven
            && other_versions.clone().all(|version| waited(version));
        if !waits {
            gone.extend(u64::try_from(*seq));
        }
    }
    Ok((gone, known))
}

fn retire_waiting(
    conn: &Connection,
    settling: &mut Settling,
    counts: &mut Counts,
) -> rusqlite::Result<()> {
    let waiting: Vec<u64> = conn
        .prepare("SELECT device_seq FROM generations WHERE published=0 ORDER BY device_seq")?
        .query_map([], |row| get_unsigned(row, 0))?
        .collect::<rusqlite::Result<_>>()?;
    for seq in waiting {
        retire_generation(conn, seq, CAUSE)?;
        settling.backups.insert(seq);
        counts.retired_backups += 1;
    }
    // The exclusions correct the map of known objects, which is wrong without them.
    // The next backup makes the map again from the published one.
    conn.execute_batch("DELETE FROM dedup_map_chunks; DELETE FROM dedup_map_meta;")?;
    conn.execute(&format!("DELETE FROM {EXCLUSIONS}"), [])?;
    for table in [
        ATTEMPTS,
        "publication_claim_batches",
        "publication_reservations",
        "publication_sources",
        "publication_upload_receipts",
    ] {
        conn.execute(&format!("DELETE FROM {table}"), [])?;
    }
    Ok(())
}

/// Count both sums over the list of backups anew, with the statements of the
/// migrations that made them. Nothing else ever does.
pub(super) fn count_sums(conn: &Connection) -> rusqlite::Result<()> {
    for table in ["generation_status_counts", "published_history_summary"] {
        let begin = format!("INSERT INTO {table}");
        let statement = MIGRATIONS
            .iter()
            .find_map(|migration| {
                let from = migration.statements.find(&begin)?;
                migration.statements[from..].split(';').next()
            })
            .ok_or(rusqlite::Error::InvalidQuery)?;
        conn.execute(&format!("DELETE FROM {table}"), [])?;
        conn.execute(statement, [])?;
    }
    Ok(())
}

/// Files that were brought into a project: a file without its row becomes a second
/// copy beside the person's own the next time, and never overwrites it. A row in
/// doubt could do that, so it goes.
pub(super) fn settle_project_files(conn: &Connection, missing: &[Missing]) -> rusqlite::Result<()> {
    const KEY: [&str; 2] = ["target_root", "relative_path"];
    let key = |columns: &[(String, Value)]| -> Option<[Value; 2]> {
        let column = |name: &str| {
            let mut columns = columns.iter();
            columns
                .find(|(column, _)| column == name)
                .map(|(_, value)| value.clone())
        };
        Some([column(KEY[0])?, column(KEY[1])?])
    };
    for one in missing {
        let Some((table, Group::ProjectFile)) = entry(&one.table) else {
            continue;
        };
        let disputed = one.disputed.iter().map(|row| (&row.table, &row.table));
        let spans = one.unconfirmed.iter().flat_map(|one| &one.key_spans);
        for (first, last) in disputed.chain(spans.map(|span| (&span.first, &span.last))) {
            let (Some([root, path]), Some([last_root, last_path])) = (key(first), key(last)) else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            conn.execute(
                &format!(
                    "DELETE FROM {table} WHERE (target_root,relative_path)>=(?1,?2)
                         AND (target_root,relative_path)<=(?3,?4)"
                ),
                [root, path, last_root, last_path],
            )?;
        }
    }
    Ok(())
}

/// The newest step of this program's own chain that the database has.
pub(super) fn schema_step(conn: &Connection) -> rusqlite::Result<u32> {
    conn.query_row(
        "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace=?1",
        [crate::NS],
        |row| row.get::<_, Option<u32>>(0),
    )
    .optional()
    .map(|step| step.flatten().unwrap_or(0))
}
