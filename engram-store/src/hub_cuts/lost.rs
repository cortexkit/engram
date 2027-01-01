//! Older parts of streams that this computer had only in the cloud.
//!
//! A fold uploads a session and drops the uploaded payload here. If cloud
//! backup then ends, nothing can bring that payload back, and the clear raises
//! the stream's floor over it so that readers don't run into a gap. Such a
//! floor looks like one that a module set by trimming, but the module still
//! expects the older part. A row here tells the two apart.

use super::*;

pub(crate) const MIGRATION: Migration = Migration {
    version: 84,
    statements: "
        CREATE TABLE session_lost_prefixes (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            stream TEXT NOT NULL,
            lost_through INTEGER NOT NULL CHECK(lost_through>0),
            PRIMARY KEY(session_ref,stream)
        ) STRICT;
        -- Floors that were raised before this table existed. Such a floor ends
        -- a record that still has its index row but no payload. A stream that
        -- was trimmed or deleted can look like this until its index rows are
        -- removed, so those are left out.
        INSERT OR IGNORE INTO session_lost_prefixes(session_ref,stream,lost_through)
        SELECT f.session_ref,f.stream,f.floor
        FROM session_stream_floors f
        JOIN session_local_only_floors l
          ON l.session_ref=f.session_ref AND l.stream=f.stream
        JOIN session_record_index i
          ON i.session_ref=f.session_ref AND i.stream=f.stream AND i.end_offset=f.floor
        WHERE f.floor>0
          AND NOT EXISTS(SELECT 1 FROM session_wal_records w
              WHERE w.session_ref=i.session_ref AND w.seq=i.seq)
          AND NOT EXISTS(SELECT 1 FROM session_discard_requests d
              WHERE d.session_ref=f.session_ref AND d.stream=f.stream)
          AND NOT EXISTS(SELECT 1 FROM session_trim_requests t
              WHERE t.session_ref=f.session_ref AND t.stream=f.stream
                AND t.requested_floor>=f.floor);
    ",
};

/// A wipe that an earlier program left unfinished clears the store before the
/// table exists.
fn ready(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_lost_prefixes')",
        [],
        |row| row.get(0),
    )
}

/// The payload up to `through` is gone. A module that asked to trim as much
/// doesn't miss it.
pub(super) fn record(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    through: u64,
) -> rusqlite::Result<bool> {
    if !ready(conn)? {
        return Ok(false);
    }
    let has_cause = held::unexplained_ready(conn)?;
    let proven = if has_cause {
        let local = retention::floor_state(conn, session, stream)?.map_or(0, |state| state.0);
        let signed = retention::confirmed_state(conn, session)?
            .and_then(|state| {
                state
                    .streams
                    .into_iter()
                    .find(|signed| signed.label == stream)
            })
            .map_or(0, |signed| signed.floor);
        let held = held::last_unexplained_end(conn, session, stream)?;
        let from = local
            .max(signed)
            .max(lost_through(conn, session, stream)?.unwrap_or(0));
        let deliberate =
            retention::module_trim_state(conn, session, stream)?.map_or(0, |trim| trim.len());
        // A receiver can read earlier records from its hub move than the cloud
        // head includes. Pruning later payload doesn't explain why the cloud
        // started late, or why other records were set aside.
        held <= deliberate
            && (from <= deliberate
                || proof_through(conn, session, stream)?.is_some_and(|through| through >= from))
    } else {
        false
    };
    let changed = conn.execute(
        "INSERT INTO session_lost_prefixes(session_ref,stream,lost_through)
         SELECT ?1,?2,?3 WHERE NOT EXISTS(
             SELECT 1 FROM session_trim_requests
             WHERE session_ref=?1 AND stream=?2 AND requested_floor>=?3)
         ON CONFLICT(session_ref,stream) DO UPDATE SET
             lost_through=MAX(lost_through,excluded.lost_through)",
        params![session, stream, sql_u64(through)?],
    )?;
    if has_cause && changed != 0 {
        conn.execute(
            "UPDATE session_lost_prefixes SET cause=?4
             WHERE session_ref=?1 AND stream=?2 AND lost_through=?3",
            params![
                session,
                stream,
                sql_u64(through)?,
                if proven { "payload_gone" } else { "unknown" }
            ],
        )?;
    }
    Ok(changed != 0)
}

/// A takeover adopted a cloud floor over records that were held here, although
/// no module here had asked for that.
pub(crate) fn record_adopted_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    if ready(conn)? {
        conn.execute(
            "INSERT INTO session_lost_prefixes(session_ref,stream,lost_through) VALUES(?1,?2,?3)
             ON CONFLICT(session_ref,stream) DO UPDATE SET lost_through=excluded.lost_through",
            params![session, stream, sql_u64(floor)?],
        )?;
        if held::unexplained_ready(conn)? {
            conn.execute(
                "UPDATE session_lost_prefixes SET cause='cloud_floor_adopted'
                 WHERE session_ref=?1 AND stream=?2",
                params![session, stream],
            )?;
        }
    }
    Ok(())
}

/// Records up to `through` can't be read any more because the database was damaged.
/// Nothing proves that the cloud ever had them.
pub(crate) fn record_damage(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    through: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_lost_prefixes(session_ref,stream,lost_through,cause)
         VALUES(?1,?2,?3,'unknown') ON CONFLICT(session_ref,stream) DO UPDATE SET
             lost_through=MAX(lost_through,excluded.lost_through),cause='unknown'",
        params![session, stream, sql_u64(through)?],
    )?;
    Ok(())
}

pub(crate) fn proof_through(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT lost_through FROM session_lost_prefixes
         WHERE session_ref=?1 AND stream=?2 AND cause='payload_gone'",
        params![session, stream],
        |r| get_unsigned(r, 0),
    )
    .optional()
}

/// Where the lost part of the stream ends, if it has one.
pub(crate) fn lost_through(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    if !ready(conn)? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT lost_through FROM session_lost_prefixes WHERE session_ref=?1 AND stream=?2",
        params![session, stream],
        |row| get_unsigned(row, 0),
    )
    .optional()
}

/// The stream came back whole, or nobody expects its older part any more.
pub(crate) fn forget(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<()> {
    if ready(conn)? {
        conn.execute(
            "DELETE FROM session_lost_prefixes WHERE session_ref=?1 AND stream=?2",
            params![session, stream],
        )?;
    }
    Ok(())
}

/// The cloud has this session from its very start, and the caller has compared
/// it with the local history: every lost part is readable from there again.
/// Commits that list their streams' floors do this through
/// `write_confirmed_state`; those of a session that was never trimmed list none.
pub(crate) fn reopen_from_start(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<()> {
    let HistoryTables {
        floors, offsets, ..
    } = resolve_history(conn, HistoryScope::Live(session))?;
    if !ready(conn)? {
        return Ok(());
    }
    let lost: Vec<String> = conn
        .prepare(&format!(
            "SELECT p.stream FROM session_lost_prefixes p
             JOIN {floors} f USING(session_ref,stream)
             WHERE p.session_ref=?1 AND p.lost_through=f.floor"
        ))?
        .query_map([session], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for stream in lost {
        if retention::reopen_at_module_trim(conn, session, &stream, 0)? {
            forget(conn, session, &stream)?;
        }
    }
    conn.execute(
        &format!(
            "DELETE FROM {target} WHERE {generation}session_ref=?1
         AND EXISTS(SELECT 1 FROM session_lost_prefixes p
             WHERE p.session_ref={target}.session_ref
               AND p.stream={target}.stream
               AND p.lost_through={target}.floor)",
            target = floors.write()?.table,
            generation = floors.write()?.filter(floors.write()?.table)
        ),
        [session],
    )?;
    for table in ["session_local_only_floors", "session_lost_prefixes"] {
        conn.execute(
            &format!(
                "DELETE FROM {table} WHERE session_ref=?1
                 AND EXISTS(SELECT 1 FROM {offsets} o
                     WHERE o.session_ref={table}.session_ref AND o.stream={table}.stream)
                 AND NOT EXISTS(SELECT 1 FROM {floors} f
                     WHERE f.session_ref={table}.session_ref AND f.stream={table}.stream)"
            ),
            [session],
        )?;
    }
    Ok(())
}

impl EngramStore {
    /// Whether the older part of the stream was only in a cloud backup that has
    /// ended on this computer.
    pub fn session_history_is_lost(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| lost_through(conn, session, stream))
            .map(|lost| lost.is_some())
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{source_read_tests::*, tests::TestStore};
    use super::*;

    const FLOOR: u64 = 12 * RECORD as u64;

    /// A long session after a fold, on a computer whose cloud backup has ended.
    fn ended(name: &str) -> (TestStore, EngramStore, CutItem) {
        let (dir, store, item) = source(name);
        prune_confirmed_prefix(&store);
        store.clear_for_unenroll().unwrap();
        (dir, store, item)
    }

    fn lost(store: &EngramStore) -> Option<u64> {
        store
            .inner
            .with_conn(|conn| lost_through(conn, SESSION, STREAM))
            .unwrap()
    }

    fn signed(store: &EngramStore, floor: u64) -> SessionConfirmedState {
        let (chaining, tail) = store
            .inner
            .with_conn_snapshot(|conn| retention::indexed_state(conn, SESSION, STREAM, floor))
            .unwrap()
            .map_or_else(
                || (RunningSha256::new().chaining_value(), Vec::new()),
                |(_, chaining, tail)| (chaining.try_into().unwrap(), tail),
            );
        SessionConfirmedState {
            last_seq: RECORDS as u64,
            streams: vec![engram_core::commit::SessionStream {
                label: STREAM.into(),
                floor,
                end: (RECORDS * RECORD) as u64,
                sha_chaining: chaining,
                sha_tail: tail,
            }],
            reservations: Default::default(),
        }
    }

    fn confirm(store: &EngramStore, state: &SessionConfirmedState) {
        store
            .inner
            .with_conn_fenced(|conn| retention::write_confirmed_state(conn, SESSION, state))
            .unwrap();
    }

    fn floor(store: &EngramStore) -> u64 {
        store
            .session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .map_or(0, |(floor, _)| floor)
    }

    #[test]
    fn a_seal_refuses_a_history_that_ended_with_the_cloud_backup() {
        let (dir, store, item) = ended("lost-seal");
        assert_eq!((floor(&store), lost(&store)), (FLOOR, Some(FLOOR)));
        for store in [store.clone(), store.enrollment_scope().unwrap()] {
            assert!(matches!(
                seal_source(&store, &item),
                CutOutcome::Refused { code, .. } if code == "cut_history_lost"
            ));
        }
        for table in ["session_cuts", "session_cut_containers"] {
            let rows: u64 = raw_db(&dir)
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    get_unsigned(row, 0)
                })
                .unwrap();
            assert_eq!(rows, 0, "{table}");
        }

        // The chat was deleted, so nobody misses its older part.
        store
            .discard_session_stream(SESSION, STREAM, false, false)
            .unwrap();
        assert_eq!(lost(&store), None);
        assert!(matches!(seal_source(&store, &item), CutOutcome::Row(_)));
    }

    #[test]
    fn a_trimmed_or_complete_stream_is_not_lost() {
        let (_dir, store, item) = source("lost-complete");
        store.clear_for_unenroll().unwrap();
        assert_eq!(lost(&store), None);
        assert!(matches!(seal_source(&store, &item), CutOutcome::Row(_)));

        let (dir, store, item) = source("lost-trimmed");
        prune_confirmed_prefix(&store);
        raw_db(&dir)
            .execute(
                "INSERT INTO session_trim_requests VALUES(?1,?2,?3)",
                params![SESSION, STREAM, sql_u64(FLOOR).unwrap()],
            )
            .unwrap();
        store.clear_for_unenroll().unwrap();
        assert_eq!((floor(&store), lost(&store)), (FLOOR, None));
        assert!(matches!(seal_source(&store, &item), CutOutcome::Row(_)));
    }

    #[test]
    fn a_floor_raised_by_an_earlier_program_is_recognised() {
        let history = crate::session_history::PRE_GENERATIONS;
        for (change, expected) in [
            ("", Some(FLOOR)),
            // Deleted here; the clean-up hasn't reached the index row.
            (
                &format!(
                    "INSERT INTO session_discard_requests(session_ref,stream,target,prune_cursor)
                 SELECT session_ref,stream,floor,1 FROM {floors};",
                    floors = history.floors
                ),
                None,
            ),
            // Signed in the cloud, so it was a trim.
            ("DELETE FROM session_local_only_floors;", None),
            // Trimmed, and the index rows are gone.
            (
                &format!(
                    "DELETE FROM {index} WHERE end_offset<=49152;",
                    index = history.index
                ),
                None,
            ),
        ] {
            let dir = crate::tests::store_dir();
            let descriptor = crate::tests::descriptor_at(&dir);
            let chain = MIGRATIONS
                .split_at(MIGRATIONS.partition_point(|m| m.version < MIGRATION.version))
                .0;
            let old = crate::open_sqlite(&descriptor).unwrap();
            old.migrate(crate::NS, chain).unwrap();
            old.with_conn_fenced(|conn| {
                let mut sha = engram_core::session_index::RunningSha256::new();
                sha.update(&vec![1; FLOOR as usize]);
                conn.execute(&format!("INSERT INTO {}(session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5)", history.floors),
                    params![SESSION, STREAM, sql_u64(FLOOR)?, sha.chaining_value(), sha.tail()])?;
                conn.execute(&format!("INSERT INTO {}(session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail) VALUES(?1,12,?2,?3,?4,?5,?6)", history.index),
                    params![SESSION, STREAM, sql_u64(FLOOR - RECORD as u64)?, sql_u64(FLOOR)?, sha.chaining_value(), sha.tail()])?;
                conn.execute("INSERT INTO session_local_only_floors(session_ref,stream) VALUES(?1,?2)", params![SESSION,STREAM])?;
                conn.execute_batch(change)
            }).unwrap();
            drop(old);
            let store = EngramStore::open(&descriptor).unwrap();
            assert_eq!(lost(&store), expected, "{change}");
            drop(store);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn the_same_account_brings_the_older_part_back_but_another_one_does_not() {
        let (_dir, store, _) = ended("lost-same-account");
        confirm(&store, &signed(&store, 0));
        assert_eq!((floor(&store), lost(&store)), (0, None));
        assert!(!store.session_floor_is_local_only(SESSION, STREAM).unwrap());

        // A session that was never trimmed has no floors in its commit.
        let (_dir, store, _) = ended("lost-same-account-untrimmed");
        store
            .inner
            .with_conn_fenced(|conn| reopen_from_start(conn, SESSION))
            .unwrap();
        assert_eq!((floor(&store), lost(&store)), (0, None));
        assert!(!store.session_floor_is_local_only(SESSION, STREAM).unwrap());

        let (_dir, store, item) = ended("lost-other-account");
        confirm(&store, &signed(&store, FLOOR));
        assert_eq!((floor(&store), lost(&store)), (FLOOR, Some(FLOOR)));
        assert!(matches!(
            seal_source(&store, &item),
            CutOutcome::Refused { code, .. } if code == "cut_history_lost"
        ));
        // Another computer of that account trimmed more than was lost.
        confirm(&store, &signed(&store, FLOOR + RECORD as u64));
        assert_eq!(lost(&store), None);
    }
}
