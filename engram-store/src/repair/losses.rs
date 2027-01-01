//! Which chat misses what, from what the library says about each table.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_store::repair::{KnownRow, Missing};
use rusqlite::{types::Value, Connection, OptionalExtension};

use super::{
    tables::{entry, Group, TABLES},
    Session,
};
use crate::{
    fixed_bytes, get_unsigned,
    session_history::{HistoryTables, GENERATED, ORIGINAL},
    sql_u64,
};

pub(super) const SEQUENCE_FLOORS: &str = "session_sequence_floors";

/// What both full indexes say about a lost row of the record index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Named {
    pub(super) stream: Option<String>,
    pub(super) end: Option<u64>,
}

/// What one chat misses. Rows that are there and that something contradicts, or
/// that nothing confirms, count as missing.
#[derive(Debug, Default)]
pub(super) struct ChatLoss {
    /// Texts, by their numbers.
    pub(super) texts: BTreeSet<u64>,
    /// Those of them that are still there, in doubt.
    pub(super) doubtful_texts: BTreeSet<u64>,
    /// Rows of the record index.
    pub(super) rows: BTreeMap<u64, Named>,
    /// Those of them that are still there, in doubt.
    pub(super) doubtful_rows: BTreeSet<u64>,
    /// Streams whose end is lost.
    pub(super) ends: BTreeSet<String>,
    /// Streams whose start is lost.
    pub(super) floors: BTreeSet<String>,
    pub(super) sequence_floor: bool,
    /// Tables of its state in the cloud.
    pub(super) upload: BTreeSet<&'static str>,
    /// Something is missing of a copy that isn't the one in use, so a move put it
    /// there or still needs it.
    pub(super) other_copy: bool,
    /// The largest record number that a lost or doubtful row had.
    pub(super) largest: u64,
}

impl ChatLoss {
    pub(super) fn misses_history(&self) -> bool {
        !(self.texts.is_empty()
            && self.rows.is_empty()
            && self.ends.is_empty()
            && self.floors.is_empty())
            || self.sequence_floor
    }
}

#[derive(Default)]
pub(super) struct Losses {
    pub(super) chats: BTreeMap<Session, ChatLoss>,
    /// Tables of which more can be missing than is known, so that any chat can be
    /// concerned.
    pub(super) open: BTreeSet<&'static str>,
}

fn blob16(value: Option<&Value>) -> Option<Session> {
    match value {
        Some(Value::Blob(bytes)) => bytes.as_slice().try_into().ok(),
        _ => None,
    }
}

fn unsigned(value: Option<&Value>) -> Option<u64> {
    match value {
        Some(Value::Integer(number)) => u64::try_from(*number).ok(),
        _ => None,
    }
}

fn text(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::Text(text)) => Some(text.clone()),
        _ => None,
    }
}

/// The row numbers of the rows that are there and count as missing.
pub(super) fn doubtful(conn: &Connection, one: &Missing) -> rusqlite::Result<BTreeSet<i64>> {
    let mut rows: BTreeSet<i64> = one
        .disputed
        .iter()
        .filter_map(|row| row.row_number)
        .collect();
    let mut within = conn.prepare(&format!(
        "SELECT rowid FROM \"{}\" WHERE rowid BETWEEN ?1 AND ?2",
        one.table
    ))?;
    for range in one.unconfirmed.iter().flat_map(|one| &one.ranges) {
        let bounds = [
            range.first.unwrap_or(i64::MIN),
            range.last.unwrap_or(i64::MAX),
        ];
        for row in within.query_map(bounds, |row| row.get(0))? {
            rows.insert(row?);
        }
    }
    Ok(rows)
}

/// A row as it counts here: lost, or there and in doubt.
struct Lost {
    session: Option<Session>,
    generation: Option<i64>,
    seq: Option<u64>,
    stream: Option<String>,
    end: Option<u64>,
    is_there: bool,
}

impl Lost {
    fn known(row: &KnownRow) -> Self {
        Self {
            session: blob16(row.column("session_ref")),
            generation: unsigned(row.column("generation_id")).and_then(|id| id.try_into().ok()),
            seq: unsigned(row.column("seq")),
            stream: text(row.column("stream")),
            end: unsigned(row.column("end_offset")),
            is_there: false,
        }
    }

    fn there(conn: &Connection, table: &str, number: i64) -> rusqlite::Result<Self> {
        let mut query = conn.prepare(&format!("SELECT * FROM \"{table}\" WHERE rowid=?1"))?;
        let names: Vec<String> = query.column_names().map(str::to_owned).collect();
        let columns = query.query_row([number], |row| {
            names
                .into_iter()
                .enumerate()
                // Texts can be long, and nobody asks for them here.
                .filter(|(_, name)| name != "bytes")
                .map(|(nth, name)| Ok((name, row.get::<_, Value>(nth)?)))
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let column = |name: &str| {
            let mut columns = columns.iter();
            columns
                .find(|(column, _)| column == name)
                .map(|(_, value)| value)
        };
        Ok(Self {
            session: blob16(column("session_ref")),
            generation: unsigned(column("generation_id")).and_then(|id| id.try_into().ok()),
            seq: unsigned(column("seq")),
            stream: text(column("stream")),
            end: unsigned(column("end_offset")),
            is_there: true,
        })
    }
}

impl Losses {
    pub(super) fn collect(conn: &Connection, missing: &[Missing]) -> rusqlite::Result<Self> {
        let mut losses = Self::default();
        for one in missing {
            let Some((table, group)) = entry(&one.table) else {
                continue;
            };
            if !matches!(group, Group::History | Group::Upload) {
                continue;
            }
            let mut complete = one.exact || one.ranges.is_empty() && one.left_out == 0;
            let doubtful = doubtful(conn, one)?;
            let there = doubtful
                .into_iter()
                .map(|number| Lost::there(conn, table, number));
            for row in one.rows.iter().map(|row| Ok(Lost::known(row))).chain(there) {
                complete &= losses.add(conn, table, group, row?)?;
            }
            if !complete {
                losses.open.insert(table);
            }
        }
        Ok(losses)
    }

    /// Returns whether the row could be given to a chat.
    fn add(
        &mut self,
        conn: &Connection,
        table: &'static str,
        group: Group,
        row: Lost,
    ) -> rusqlite::Result<bool> {
        let is_generated = GENERATED.names().contains(&table);
        let session = match (row.session, row.generation) {
            (Some(session), _) => Some(session),
            (None, Some(generation)) => conn
                .query_row(
                    "SELECT session_ref FROM session_history_generations WHERE generation_id=?1",
                    [generation],
                    |row| fixed_bytes::<16>(row.get(0)?, "invalid history session"),
                )
                .optional()?,
            (None, None) => None,
        };
        let Some(session) = session else {
            return Ok(false);
        };
        let loss = self.chats.entry(session).or_default();
        loss.largest = loss.largest.max(row.seq.unwrap_or(0));
        if group == Group::Upload {
            loss.upload.insert(table);
            return Ok(true);
        }
        if table == SEQUENCE_FLOORS {
            loss.sequence_floor = true;
            if row.is_there {
                let floor = "SELECT floor FROM session_sequence_floors WHERE session_ref=?1";
                let floor: u64 = conn.query_row(floor, [session], |row| get_unsigned(row, 0))?;
                loss.largest = loss.largest.max(floor);
            }
            return Ok(true);
        }
        let live: Option<i64> = conn
            .query_row(
                "SELECT generation_id FROM session_live_generations WHERE session_ref=?1",
                [session],
                |row| row.get(0),
            )
            .optional()?;
        if is_generated != live.is_some() || (is_generated && row.generation != live) {
            loss.other_copy = true;
            return Ok(true);
        }
        let HistoryTables {
            records,
            index,
            offsets,
            ..
        } = if is_generated { GENERATED } else { ORIGINAL };
        Ok(if table == records || table == index {
            let Some(seq) = row.seq else {
                return Ok(false);
            };
            if table == records {
                loss.texts.insert(seq);
                if row.is_there {
                    loss.doubtful_texts.insert(seq);
                }
            } else {
                loss.rows.insert(
                    seq,
                    Named {
                        stream: row.stream,
                        end: row.end,
                    },
                );
                if row.is_there {
                    loss.doubtful_rows.insert(seq);
                }
            }
            true
        } else if let Some(stream) = row.stream {
            if table == offsets {
                loss.ends.insert(stream)
            } else {
                loss.floors.insert(stream)
            };
            true
        } else {
            false
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.chats.is_empty() && self.open.is_empty()
    }

    /// Whether more of the tables with the history in use can be missing than is
    /// known.
    pub(super) fn history_is_open(&self) -> bool {
        let tables = ORIGINAL.names().into_iter().chain(GENERATED.names());
        tables.into_iter().any(|table| self.open.contains(table))
    }

    /// Where a table of one row for each chat misses more than is known, a chat
    /// without a row can be concerned. Where a chat can have several rows, any can.
    pub(super) fn add_open_tables(&mut self, conn: &Connection) -> rusqlite::Result<()> {
        if self.open.is_empty() {
            return Ok(());
        }
        let chats = every_chat(conn)?;
        for table in self.open.clone() {
            let is_floor = table == SEQUENCE_FLOORS;
            let is_upload = matches!(entry(table), Some((_, Group::Upload)));
            if !(is_floor || is_upload) {
                continue;
            }
            let single: bool = conn.query_row(
                "SELECT COUNT(*)=1 FROM pragma_table_info(?1) WHERE pk>0",
                [table],
                |row| row.get(0),
            )?;
            let mut has_row = conn.prepare(&format!(
                "SELECT EXISTS(SELECT 1 FROM \"{table}\" WHERE session_ref=?1)"
            ))?;
            for chat in &chats {
                if single && has_row.query_row([chat], |row| row.get(0))? {
                    continue;
                }
                let loss = self.chats.entry(*chat).or_default();
                if is_floor {
                    loss.sequence_floor = true;
                } else {
                    loss.upload.insert(table);
                }
            }
        }
        Ok(())
    }
}

/// Every chat of which any table knows.
pub(super) fn every_chat(conn: &Connection) -> rusqlite::Result<BTreeSet<Session>> {
    let mut chats = BTreeSet::new();
    for (table, _) in TABLES {
        if !crate::has_session_ref_column(conn, table)? {
            continue;
        }
        let mut query = conn.prepare(&format!("SELECT DISTINCT session_ref FROM \"{table}\""))?;
        for chat in query.query_map([], |row| row.get::<_, Vec<u8>>(0))? {
            chats.insert(fixed_bytes(chat?, "invalid chat in a table")?);
        }
    }
    Ok(chats)
}

/// Remove rows of a chat's history in use, for a list of record numbers.
pub(super) fn delete_numbers(
    conn: &Connection,
    table: crate::session_history::HistoryTable<'_>,
    session: Session,
    numbers: impl IntoIterator<Item = u64>,
) -> rusqlite::Result<()> {
    let target = table.write()?;
    let mut delete = conn.prepare(&format!(
        "DELETE FROM {} AS h WHERE {}h.session_ref=?1 AND h.seq=?2",
        target.table,
        target.filter("h")
    ))?;
    for number in numbers {
        delete.execute(rusqlite::params![session, sql_u64(number)?])?;
    }
    Ok(())
}
