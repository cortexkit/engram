//! Reclaim physical history without changing any logical session or cut state.

use super::*;
use std::collections::VecDeque;

mod eligibility;
mod rows;

const PAGE: usize = 32;

#[derive(Clone, Copy, Debug)]
struct CopyKey {
    session: [u8; 16],
    generation: Option<i64>,
}

impl CopyKey {
    fn history(self, conn: &rusqlite::Connection) -> rusqlite::Result<ResolvedHistory<'_>> {
        resolve_history(
            conn,
            HistoryScope::Physical(SessionHistoryGeneration::from_sql_id(self.generation)),
        )
    }
}

#[derive(Default)]
enum Scan {
    #[default]
    Start,
    Originals([u8; 16]),
    Generated(i64),
    Done,
}

/// A pass can forget its cursor on restart: previously committed batches have
/// already removed their rows. No phase or ownership decision is cached here.
#[derive(Default)]
pub struct HistoryCleanup {
    scan: Scan,
    page: VecDeque<CopyKey>,
    active: Option<(CopyKey, rows::Position)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HistoryCleanupStep {
    More { deleted: usize, unexplained: bool },
    Done,
}

/// Whether a cut, an import, an archive or a restore that isn't finished names this
/// chat, whichever copy of it that is about. What can't be told counts as unfinished.
pub(crate) fn is_needed(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    let copies: Vec<i64> = conn
        .prepare("SELECT generation_id FROM session_history_generations WHERE session_ref=?1")?
        .query_map([session], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for generation in std::iter::once(None).chain(copies.into_iter().map(Some)) {
        let key = CopyKey {
            session,
            generation,
        };
        if eligibility::holder(conn, key)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

impl EngramStore {
    /// Do at most one page lookup or one deletion batch. Holders and the live
    /// pointer are checked inside the transaction that could delete the rows.
    pub fn clean_session_history_step(
        &self,
        cursor: &mut HistoryCleanup,
    ) -> Result<HistoryCleanupStep, EngramStoreError> {
        use eligibility::Eligibility;
        if cursor.active.is_none() {
            if let Some(key) = cursor.page.pop_front() {
                cursor.active = Some((key, rows::Position::default()));
            } else if matches!(cursor.scan, Scan::Done) {
                return Ok(HistoryCleanupStep::Done);
            } else {
                self.inner.with_read_snapshot(|conn| page(conn, cursor))?;
                return Ok(HistoryCleanupStep::More {
                    deleted: 0,
                    unexplained: false,
                });
            }
        }
        let (key, position) = cursor.active.as_ref().expect("selected cleanup copy");
        // Deleting unreachable history cannot change which leases can renew.
        // Keep the cached renewal schedule valid across these batches.
        let (resume, deleted, unexplained) =
            self.inner
                .with_conn_fenced(|conn| match eligibility::check(conn, *key)? {
                    Eligibility::Protected => Ok((None, 0, false)),
                    Eligibility::Unknown => Ok((None, 0, true)),
                    Eligibility::AbortedCandidate | Eligibility::Replaced => {
                        let (next, count) = rows::step(conn, *key, position)?;
                        Ok((next, count, false))
                    }
                })?;
        cursor.active = resume.map(|next| (*key, next));
        Ok(HistoryCleanupStep::More {
            deleted,
            unexplained,
        })
    }
}

fn page(conn: &rusqlite::Connection, cursor: &mut HistoryCleanup) -> rusqlite::Result<()> {
    if matches!(cursor.scan, Scan::Start) && !session_history::generations_ready(conn)? {
        cursor.scan = Scan::Done;
        return Ok(());
    }
    let (source, after, generation, present) = match cursor.scan {
        Scan::Start => (
            "session_live_generations l",
            Vec::<u8>::new().into(),
            "NULL",
            originals_present(),
        ),
        Scan::Originals(after) => (
            "session_live_generations l",
            after.to_vec().into(),
            "NULL",
            originals_present(),
        ),
        Scan::Generated(after) => (
            "session_history_generations g LEFT JOIN session_live_generations l USING(session_ref)",
            rusqlite::types::Value::Integer(after),
            "g.generation_id",
            generated_present(),
        ),
        Scan::Done => return Ok(()),
    };
    let (session, order) = if matches!(cursor.scan, Scan::Generated(_)) {
        ("g.session_ref", generation)
    } else {
        ("l.session_ref", "l.session_ref")
    };
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {session},{generation},{present} FROM {source} WHERE {order}>?1 ORDER BY {order} LIMIT {PAGE}"
    ))?;
    let mut found = stmt.query([after])?;
    let mut last = None;
    while let Some(row) = found.next()? {
        let key = CopyKey {
            session: fixed_bytes(row.get(0)?, "invalid history session")?,
            generation: row.get(1)?,
        };
        if row.get(2)? {
            cursor.page.push_back(key);
        }
        last = Some(key);
    }
    cursor.scan = match (last, &cursor.scan) {
        (
            Some(CopyKey {
                generation: Some(id),
                ..
            }),
            _,
        ) => Scan::Generated(id),
        (Some(key), _) => Scan::Originals(key.session),
        (None, Scan::Generated(_)) => Scan::Done,
        (None, _) => Scan::Generated(0),
    };
    Ok(())
}

fn history_present(tables: HistoryTables, predicate: &str) -> String {
    tables
        .names()
        .map(|table| format!("EXISTS(SELECT 1 FROM {table} h WHERE {predicate})"))
        .join(" OR ")
}

fn originals_present() -> String {
    let history = history_present(session_history::ORIGINAL, "h.session_ref=l.session_ref");
    format!(
        "{history} OR EXISTS(SELECT 1 FROM session_held_ranges h
             WHERE h.generation_id=0 AND h.session_ref=l.session_ref AND h.retired=1)"
    )
}

fn generated_present() -> String {
    let history = history_present(
        session_history::GENERATED,
        "h.generation_id=g.generation_id",
    );
    format!(
        "CASE WHEN l.generation_id IS g.generation_id THEN 0 ELSE {history}
             OR EXISTS(SELECT 1 FROM session_held_ranges h WHERE h.generation_id=g.generation_id
                        AND h.session_ref=g.session_ref AND h.retired=1)
              OR NOT EXISTS(SELECT 1 FROM session_cut_generations b
                            JOIN session_staged_takeover_jobs j USING(cut_id)
                            WHERE b.session_ref=g.session_ref AND b.generation_id=g.generation_id
                              AND j.phase IN ('importing','taken','accepted','released','aborted')) END"
    )
}
