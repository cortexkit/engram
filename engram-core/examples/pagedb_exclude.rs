//! Applies the table-exclusion masking that PageDb capture uses for an entry
//! with `exclude_tables` (`engram_core::page_exclude`) to a COPY of a database,
//! and measures what it changes. An operator tool: it shows, against a copy of
//! a real store, what a declared exclusion would empty, warn about or refuse.
//!
//! The database argument is always opened read-only and read through
//! `sqlite_dbpage` inside one read transaction, the way PageDb capture reads
//! its source. Run it on a copy (for example one taken with
//! `sqlite3 "file:<live>?mode=ro" ".backup <copy>"`), never on a live store:
//! a read-only handle on a WAL database still creates its `-shm` file.
//!
//! Usage:
//!   pagedb_exclude mask <db> <out.db> <table>...
//!       Write the masked database to <out.db> (which must not exist), print
//!       the exclusion plan, trigger warnings and page counts, then run
//!       PRAGMA integrity_check and PRAGMA foreign_key_check on <out.db>.
//!   pagedb_exclude digests <db> <out-prefix> <table>...
//!       Write one 32-byte BLAKE3 digest per page for three images of <db>:
//!       <prefix>.raw (pages as they are), <prefix>.today (free leaves zeroed,
//!       as PageDb captures an entry without exclude_tables) and <prefix>.masked
//!       (the masked image).
//!   pagedb_exclude diff <a.digests> <b.digests>
//!       Count the pages whose digests differ (pages present in only one
//!       count as differing).
//!   pagedb_exclude plan <db> <table>...
//!       Print the exclusion plan and its trigger warnings without masking.
//!   pagedb_exclude tables <db> [limit]
//!       List the largest tables by dbstat, with their indexes' pages added.
//!   pagedb_exclude triggers <db> <table-or-prefix*>...
//!       List every trigger that is defined on, or writes into, a named table.
//!
//!   cargo run --release -p engram-core --example pagedb_exclude -- mask copy.db out.db logs

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use engram_core::page_exclude::{
    dbpage_geometry, mask_connection, read_freelist, read_triggers, write_masked_file, MaskedPage,
};
use rusqlite::{Connection, OpenFlags};

#[path = "support/cli.rs"]
mod cli;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn open_read_only(path: &Path) -> Fallible<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn mask(db: &Path, out: &Path, excluded: &[&str]) -> Fallible<()> {
    let connection = open_read_only(db)?;
    connection.execute_batch("BEGIN")?;
    let started = std::time::Instant::now();
    let (plan, image) = mask_connection(&connection, excluded)?;
    let mask_time = started.elapsed();
    let (page_count, page_size) = dbpage_geometry(&connection)?;
    for tree in &plan.trees {
        println!(
            "tree {:<48} table {:<36} root {:>8} {:?}",
            tree.name, tree.table, tree.root, tree.kind
        );
    }
    for warning in &plan.warnings {
        println!(
            "WARNING trigger {} on {} writes [{}]: {:?}",
            warning.trigger,
            warning.table,
            warning.writes.join(", "),
            warning.direction
        );
    }
    let started = std::time::Instant::now();
    let written = write_masked_file(&connection, &image, out)?;
    let write_time = started.elapsed();
    connection.execute_batch("COMMIT")?;
    let excluded_pages = image.tree_pages - plan.trees.len() as u64;
    println!(
        "pages {page_count} of {page_size} bytes ({:.1} MiB); excluded trees held {} pages \
         ({:.1} MiB, {:.2}% of the file); {} roots kept as empty leaves",
        mib(page_count as u64 * page_size as u64),
        image.tree_pages,
        mib(image.tree_pages * page_size as u64),
        100.0 * image.tree_pages as f64 / f64::from(page_count),
        plan.trees.len()
    );
    println!(
        "freelist {} -> {} pages ({} newly free) on {} trunks; {} pages rewritten; \
         plan+walk {:.2?}, write {:.2?}",
        image.free_before,
        image.free_after,
        excluded_pages,
        image.trunks,
        image.pages.len(),
        mask_time,
        write_time
    );
    assert_eq!(written, u64::from(page_count));

    let masked = Connection::open(out)?;
    let started = std::time::Instant::now();
    let mut statement = masked.prepare("PRAGMA integrity_check")?;
    let report: Vec<String> = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    println!(
        "masked integrity_check ({:.2?}): {}",
        started.elapsed(),
        report.join(" | ")
    );
    let mut statement = masked.prepare("PRAGMA foreign_key_check")?;
    let violations = statement.query_map([], |_| Ok(()))?.count();
    println!("masked foreign_key_check: {violations} violations");
    for table in excluded {
        let count: i64 = masked.query_row(
            &format!("SELECT count(*) FROM \"{}\"", table.replace('"', "\"\"")),
            [],
            |row| row.get(0),
        )?;
        println!("masked {table}: {count} rows");
    }
    println!(
        "masked file size {:.1} MiB",
        mib(std::fs::metadata(out)?.len())
    );
    Ok(())
}

fn digests(db: &Path, prefix: &str, excluded: &[&str]) -> Fallible<()> {
    let connection = open_read_only(db)?;
    connection.execute_batch("BEGIN")?;
    let (page_count, page_size) = dbpage_geometry(&connection)?;
    let (plan, image) = mask_connection(&connection, excluded)?;
    let free_leaves = {
        let mut statement = connection.prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")?;
        let mut read = |number: u32| -> Result<Vec<u8>, String> {
            statement
                .query_row([number], |row| row.get(0))
                .map_err(|e| e.to_string())
        };
        read_freelist(page_count, page_size, &mut read)?.leaves
    };
    let zero = *blake3::hash(&vec![0u8; page_size]).as_bytes();
    let create = |suffix: &str| -> Fallible<std::io::BufWriter<std::fs::File>> {
        Ok(std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(format!("{prefix}.{suffix}"))?,
        ))
    };
    let (mut raw, mut today, mut masked) = (create("raw")?, create("today")?, create("masked")?);
    let mut statement = connection.prepare("SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let number: u32 = row.get(0)?;
        let data = row.get_ref(1)?.as_blob()?;
        let digest = *blake3::hash(data).as_bytes();
        raw.write_all(&digest)?;
        today.write_all(if free_leaves.contains(&number) {
            &zero
        } else {
            &digest
        })?;
        match image.pages.get(&number) {
            Some(MaskedPage::Zero) => masked.write_all(&zero)?,
            Some(MaskedPage::Bytes(bytes)) => masked.write_all(blake3::hash(bytes).as_bytes())?,
            None => masked.write_all(&digest)?,
        }
    }
    connection.execute_batch("COMMIT")?;
    raw.flush()?;
    today.flush()?;
    masked.flush()?;
    println!(
        "{page_count} pages; {} trees, {} tree pages, {} free leaves today, {} free after masking, \
         {} warnings",
        plan.trees.len(),
        image.tree_pages,
        free_leaves.len(),
        image.free_after,
        plan.warnings.len()
    );
    Ok(())
}

fn diff(a: &Path, b: &Path) -> Fallible<()> {
    let (a, b) = (std::fs::read(a)?, std::fs::read(b)?);
    let (a_pages, b_pages) = (a.len() / 32, b.len() / 32);
    let common = a_pages.min(b_pages);
    let changed = (0..common)
        .filter(|&at| a[at * 32..at * 32 + 32] != b[at * 32..at * 32 + 32])
        .count();
    let only_one = a_pages.max(b_pages) - common;
    println!(
        "pages {a_pages} vs {b_pages}: {changed} of the common pages differ, {only_one} exist in \
         only one; total changed {}",
        changed + only_one
    );
    Ok(())
}

fn tables(db: &Path, limit: usize) -> Fallible<()> {
    let connection = open_read_only(db)?;
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    let mut statement =
        connection.prepare("SELECT name, tbl_name FROM sqlite_schema WHERE rootpage > 0")?;
    for row in statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))? {
        let (name, table): (String, String) = row?;
        owners.insert(name, table);
    }
    // Aggregated dbstat: one row per b-tree, its pages and bytes.
    let mut statement = connection.prepare("SELECT name, pageno, pgsize FROM dbstat('main', 1)")?;
    let mut sizes: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut total = 0u64;
    for row in statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })? {
        let (name, pages, bytes) = row?;
        total += bytes as u64;
        let table = owners.get(&name).cloned().unwrap_or(name);
        let entry = sizes.entry(table).or_default();
        entry.0 += pages as u64;
        entry.1 += bytes as u64;
    }
    let mut sorted: Vec<_> = sizes.into_iter().collect();
    sorted.sort_by_key(|(_, (_, bytes))| std::cmp::Reverse(*bytes));
    println!("b-tree bytes in total: {:.1} MiB", mib(total));
    for (table, (pages, bytes)) in sorted.into_iter().take(limit) {
        println!(
            "{table:<48} {pages:>9} pages {:>9.1} MiB {:>6.2}%",
            mib(bytes),
            100.0 * bytes as f64 / total as f64
        );
    }
    Ok(())
}

fn triggers(db: &Path, watched: &[&str]) -> Fallible<()> {
    let connection = open_read_only(db)?;
    let matches = |table: &str| {
        let table = table.to_ascii_lowercase();
        watched.iter().any(|pattern| {
            let pattern = pattern.to_ascii_lowercase();
            match pattern.strip_suffix('*') {
                Some(prefix) => table.starts_with(prefix),
                None => table == pattern,
            }
        })
    };
    for trigger in read_triggers(&connection)? {
        if matches(&trigger.table) || trigger.writes.iter().any(|w| matches(w)) {
            println!(
                "trigger {} on {} writes [{}]",
                trigger.trigger,
                trigger.table,
                trigger.writes.join(", ")
            );
        }
    }
    Ok(())
}

fn plan(db: &Path, excluded: &[&str]) -> Fallible<()> {
    let connection = open_read_only(db)?;
    let plan = engram_core::page_exclude::plan_exclusion(&connection, excluded)?;
    for tree in &plan.trees {
        println!(
            "tree {} (table {}) root {} {:?}",
            tree.name, tree.table, tree.root, tree.kind
        );
    }
    for warning in &plan.warnings {
        println!(
            "WARNING trigger {} on {} writes [{}]: {:?}",
            warning.trigger,
            warning.table,
            warning.writes.join(", "),
            warning.direction
        );
    }
    println!(
        "{} trees, {} warnings",
        plan.trees.len(),
        plan.warnings.len()
    );
    Ok(())
}

fn main() -> Fallible<()> {
    const USAGE: &str = "usage: pagedb_exclude [--help] mask <db> <out.db> <table>... | digests <db> <out-prefix> <table>... | diff <a.digests> <b.digests> | plan <db> <table>... | tables <db> [limit] | triggers <db> <table-or-prefix*>...";
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, USAGE);
    for arg in &args {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    let rest: Vec<&str> = args.iter().skip(3).map(String::as_str).collect();
    match args.first().map(String::as_str) {
        Some("plan") if args.len() >= 3 => {
            let excluded: Vec<&str> = args.iter().skip(2).map(String::as_str).collect();
            plan(Path::new(&args[1]), &excluded)
        }
        Some("mask") if args.len() >= 3 => mask(Path::new(&args[1]), Path::new(&args[2]), &rest),
        Some("digests") if args.len() >= 3 => digests(Path::new(&args[1]), &args[2], &rest),
        Some("diff") if args.len() == 3 => diff(Path::new(&args[1]), Path::new(&args[2])),
        Some("tables") if args.len() >= 2 => tables(
            Path::new(&args[1]),
            args.get(2).map_or(Ok(40), |limit| limit.parse())?,
        ),
        Some("triggers") if args.len() >= 3 => {
            let watched: Vec<&str> = args.iter().skip(2).map(String::as_str).collect();
            triggers(Path::new(&args[1]), &watched)
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
}
