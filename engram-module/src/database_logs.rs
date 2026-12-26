//! Which files belong together because SQLite finds them by their names. A backup
//! doesn't say which of its plain files are databases, so only the names count.

const SUFFIXES: [&str; 2] = ["-wal", "-journal"];

/// Where SQLite looks for the logs of the database `file`.
pub(crate) fn logs_of(file: &str) -> [String; 2] {
    SUFFIXES.map(|suffix| format!("{file}{suffix}"))
}

/// The database that `file` would be a log of. macOS and Windows find a log
/// under any spelling of its suffix.
pub(crate) fn database_of(file: &str) -> Option<&str> {
    SUFFIXES.iter().find_map(|suffix| {
        let (database, end) = file.split_at_checked(file.len().checked_sub(suffix.len())?)?;
        let is_log =
            end.eq_ignore_ascii_case(suffix) && !database.is_empty() && !database.ends_with('/');
        is_log.then_some(database)
    })
}

#[cfg(test)]
#[test]
fn a_log_is_found_by_the_name_of_its_database() {
    assert_eq!(logs_of("a/x.db"), ["a/x.db-wal", "a/x.db-journal"]);
    for log in ["a/x.db-wal", "a/x.db-journal", "a/x.db-WAL"] {
        assert_eq!(database_of(log), Some("a/x.db"), "{log}");
    }
    for other in ["a/x.db", "a/x.db-shm", "a/-wal", "-journal", "wal", "é-wa"] {
        assert_eq!(database_of(other), None, "{other}");
    }
}
