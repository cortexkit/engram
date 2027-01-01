//! The history of one chat as it is after the damage, and the rows of it that can
//! be computed again exactly.
//!
//! Each record has its text and a row in the record index. The row names the stream
//! and the offsets, and holds the SHA-256 state of the stream at the record's end.
//! So a row follows from the state before it and the text, and a text is proven by
//! the states before and after it.

use std::collections::{BTreeMap, BTreeSet};

use engram_core::session_index::{parse_record_frame, RunningSha256};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    losses::{delete_numbers, ChatLoss, Named},
    Session,
};
use crate::{
    fixed_bytes, get_unsigned, insert_session_record_index, resolve_history, retention, sql_u64,
    HistoryScope, HistoryTables, ResolvedHistory,
};

pub(super) const CONFIRMED_STATE: &str = "session_confirmed_state";

/// A row of the record index.
#[derive(Clone, Debug)]
pub(super) struct Row {
    pub(super) seq: u64,
    pub(super) start: u64,
    pub(super) state: RunningSha256,
    /// The row is there and counts as missing.
    is_doubtful: bool,
    /// The record's text is there and in order.
    pub(super) has_text: bool,
}

impl Row {
    pub(super) fn end(&self) -> u64 {
        self.state.len()
    }
}

/// A text without a row in the index that counts.
#[derive(Clone, Debug)]
pub(super) struct Loose {
    pub(super) seq: u64,
    pub(super) start: u64,
    pub(super) end: u64,
}

#[derive(Debug, Default)]
pub(super) struct Stream {
    /// Where the stream begins, if that isn't 0.
    pub(super) floor: Option<RunningSha256>,
    /// `None` when no row says where the stream ends.
    pub(super) end: Option<u64>,
    /// Ordered by their ends.
    pub(super) rows: Vec<Row>,
    /// Ordered by their offsets.
    pub(super) loose: Vec<Loose>,
}

impl Stream {
    pub(super) fn floor(&self) -> u64 {
        self.floor.as_ref().map_or(0, RunningSha256::len)
    }

    /// The rows that aren't wholly below the stream's start.
    pub(super) fn readable(&self) -> impl Iterator<Item = &Row> {
        let floor = self.floor();
        self.rows.iter().filter(move |row| row.end() > floor)
    }

    /// The state at an offset, if the stream's start or a row that counts ends
    /// there.
    fn state_at(&self, offset: u64) -> Option<RunningSha256> {
        if let Some(floor) = self.floor.as_ref().filter(|floor| floor.len() == offset) {
            return Some(floor.clone());
        }
        if offset == 0 {
            return Some(RunningSha256::new());
        }
        self.rows
            .iter()
            .find(|row| !row.is_doubtful && row.end() == offset)
            .map(|row| row.state.clone())
    }

    /// Every offset from the start to the end belongs to a row, and only records
    /// that `may_lack` have no text.
    pub(super) fn is_whole(&self, may_lack: impl Fn(&Row) -> bool) -> bool {
        let mut at = self.floor();
        for row in self.readable() {
            if row.start != at || !(row.has_text || may_lack(row)) {
                return false;
            }
            at = row.end();
        }
        self.end == Some(at)
    }
}

pub(super) type Streams = BTreeMap<String, Stream>;

/// A record that `text` holds, if it is one of this stream and place.
fn payload(text: &[u8], stream: &str, start: u64, end: u64) -> Option<Vec<u8>> {
    let frame = parse_record_frame(text).ok()?;
    let is_it = frame.stream == stream
        && frame.offset == start
        && frame.offset.checked_add(frame.payload.len() as u64) == Some(end);
    is_it.then(|| frame.payload.to_vec())
}

fn read_text(
    conn: &Connection,
    history: &ResolvedHistory<'_>,
    session: Session,
    seq: u64,
) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        &format!(
            "SELECT bytes FROM {} WHERE session_ref=?1 AND seq=?2",
            history.records
        ),
        params![session, sql_u64(seq)?],
        |row| row.get(0),
    )
    .optional()
}

/// The history in use. `loss` says which of the rows that are there are in doubt.
pub(super) fn load(
    conn: &Connection,
    session: Session,
    loss: &ChatLoss,
) -> rusqlite::Result<Streams> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables {
        records,
        index,
        offsets,
        floors,
    } = history;
    let mut streams = Streams::new();
    let mut ends = conn.prepare(&format!(
        "SELECT stream,end_offset FROM {offsets} WHERE session_ref=?1"
    ))?;
    for end in ends.query_map([session], |row| Ok((row.get(0)?, get_unsigned(row, 1)?)))? {
        let (stream, end): (String, u64) = end?;
        let is_lost = loss.ends.contains(&stream);
        streams.entry(stream).or_default().end = (!is_lost).then_some(end);
    }
    let mut starts = conn.prepare(&format!("SELECT stream FROM {floors} WHERE session_ref=?1"))?;
    for stream in starts.query_map([session], |row| row.get::<_, String>(0))? {
        let stream = stream?;
        let floor = match loss.floors.contains(&stream) {
            true => None,
            false => retention::floor_state_in(conn, &history, session, &stream)?,
        };
        let floor = floor
            .map(|(floor, chaining, tail)| running(chaining, &tail, floor))
            .transpose()?;
        streams.entry(stream).or_default().floor = floor;
    }
    let texts: BTreeSet<u64> = conn
        .prepare(&format!("SELECT seq FROM {records} WHERE session_ref=?1"))?
        .query_map([session], |row| get_unsigned(row, 0))?
        .collect::<rusqlite::Result<_>>()?;
    let is_intact = |seq: &u64| texts.contains(seq) && !loss.doubtful_texts.contains(seq);
    let mut indexed = BTreeSet::new();
    let mut rows = conn.prepare(&format!(
        "SELECT seq,stream,start_offset,end_offset,sha_chaining,sha_tail FROM {index}
         WHERE session_ref=?1 ORDER BY end_offset,seq"
    ))?;
    let mut rows = rows.query([session])?;
    while let Some(row) = rows.next()? {
        let seq = get_unsigned(row, 0)?;
        let is_doubtful = loss.doubtful_rows.contains(&seq);
        if !is_doubtful {
            indexed.insert(seq);
        }
        let stream: String = row.get(1)?;
        streams.entry(stream).or_default().rows.push(Row {
            seq,
            start: get_unsigned(row, 2)?,
            state: running(
                row.get(4)?,
                &row.get::<_, Vec<u8>>(5)?,
                get_unsigned(row, 3)?,
            )?,
            is_doubtful,
            has_text: is_intact(&seq),
        });
    }
    for seq in texts
        .iter()
        .filter(|seq| is_intact(seq) && !indexed.contains(seq))
    {
        let Some(text) = read_text(conn, &history, session, *seq)? else {
            continue;
        };
        // Older programs wrote records without a frame, which no stream counts.
        let Ok(frame) = parse_record_frame(&text) else {
            continue;
        };
        let Some(end) = frame.offset.checked_add(frame.payload.len() as u64) else {
            continue;
        };
        let stream = streams.entry(frame.stream.to_owned()).or_default();
        stream.loose.push(Loose {
            seq: *seq,
            start: frame.offset,
            end,
        });
    }
    for stream in streams.values_mut() {
        stream.loose.sort_by_key(|text| (text.start, text.seq));
    }
    Ok(streams)
}

fn running(chaining: Vec<u8>, tail: &[u8], len: u64) -> rusqlite::Result<RunningSha256> {
    RunningSha256::from_parts(fixed_bytes(chaining, "invalid SHA-256 state")?, tail, len)
        .ok_or_else(|| crate::index_error("invalid SHA-256 state"))
}

/// Put back what follows exactly from what is left, and take it out of `loss`.
/// What stays in doubt is deleted. `rows_are_exact` says whether `loss` names every
/// lost row of the record index, and `is_exact` whether it names everything that is
/// missing of the chat's history.
///
/// Returns whether anything came back.
pub(super) fn restore(
    conn: &Connection,
    session: Session,
    loss: &mut ChatLoss,
    rows_are_exact: bool,
    is_exact: bool,
) -> rusqlite::Result<bool> {
    let before = (
        loss.texts.len(),
        loss.rows.len(),
        loss.ends.len(),
        loss.floors.len(),
    );
    // Texts come first. A row that was computed from a text can't prove that text.
    prove_texts(conn, session, loss)?;
    compute_rows(conn, session, loss, rows_are_exact)?;

    let history = resolve_history(conn, HistoryScope::Live(session))?;
    delete_numbers(
        conn,
        history.records,
        session,
        std::mem::take(&mut loss.doubtful_texts),
    )?;
    delete_numbers(
        conn,
        history.index,
        session,
        std::mem::take(&mut loss.doubtful_rows),
    )?;
    compute_floors(conn, session, loss)?;
    if is_exact && loss.rows.is_empty() && loss.texts.is_empty() && loss.floors.is_empty() {
        compute_ends(conn, session, loss)?;
    }
    for (table, lost) in [
        (history.offsets, &loss.ends),
        (history.floors, &loss.floors),
    ] {
        for stream in lost {
            delete_stream(conn, table, session, stream)?;
        }
    }
    Ok(before
        != (
            loss.texts.len(),
            loss.rows.len(),
            loss.ends.len(),
            loss.floors.len(),
        ))
}

/// A text in doubt is right when it leads from the state before it to the state
/// after it, and neither of these two comes from a row in doubt.
fn prove_texts(conn: &Connection, session: Session, loss: &mut ChatLoss) -> rusqlite::Result<()> {
    if loss.doubtful_texts.is_empty() {
        return Ok(());
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    for (label, stream) in load(conn, session, loss)? {
        for row in stream.rows.iter().filter(|row| !row.is_doubtful) {
            if !loss.doubtful_texts.contains(&row.seq) {
                continue;
            }
            let Some(text) = read_text(conn, &history, session, row.seq)? else {
                continue;
            };
            let payload = payload(&text, &label, row.start, row.end());
            let (Some(mut state), Some(payload)) = (stream.state_at(row.start), payload) else {
                continue;
            };
            state.update(&payload);
            if state == row.state {
                loss.doubtful_texts.remove(&row.seq);
                loss.texts.remove(&row.seq);
            }
        }
    }
    Ok(())
}

/// A row that was computed from the state before it and its text.
struct Computed {
    seq: u64,
    start: u64,
    state: RunningSha256,
}

fn compute_rows(
    conn: &Connection,
    session: Session,
    loss: &mut ChatLoss,
    rows_are_exact: bool,
) -> rusqlite::Result<()> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    for (label, stream) in load(conn, session, loss)? {
        let mut texts = stream.loose.iter().peekable();
        while let Some(first) = texts.next() {
            let Some(mut state) = stream.state_at(first.start) else {
                continue;
            };
            // Texts that follow each other without a row are computed in one go.
            let mut run = Vec::new();
            let mut next = Some(first);
            while let Some(text) = next {
                let bytes = read_text(conn, &history, session, text.seq)?;
                let payload = bytes.and_then(|bytes| payload(&bytes, &label, text.start, text.end));
                let Some(payload) = payload else {
                    break;
                };
                state.update(&payload);
                run.push(Computed {
                    seq: text.seq,
                    start: text.start,
                    state: state.clone(),
                });
                next = texts.next_if(|next| next.start == state.len() && next.seq > text.seq);
            }
            let proven = proven(
                conn,
                &history,
                session,
                (&label, &stream),
                &run,
                loss,
                rows_are_exact,
            )?;
            run.truncate(proven);
            for row in run {
                let Some(text) = read_text(conn, &history, session, row.seq)? else {
                    continue;
                };
                let Ok(frame) = parse_record_frame(&text) else {
                    continue;
                };
                delete_numbers(conn, history.index, session, [row.seq])?;
                insert_session_record_index(conn, &history, session, row.seq, &frame, &row.state)?;
                debug_assert_eq!(frame.offset, row.start);
                loss.rows.remove(&row.seq);
                loss.doubtful_rows.remove(&row.seq);
            }
        }
    }
    Ok(())
}

/// How many rows of `run`, from the first, something else confirms.
fn proven(
    conn: &Connection,
    history: &ResolvedHistory<'_>,
    session: Session,
    (label, stream): (&str, &Stream),
    run: &[Computed],
    loss: &ChatLoss,
    rows_are_exact: bool,
) -> rusqlite::Result<usize> {
    let Some(last) = run.last() else {
        return Ok(0);
    };
    let end = last.state.len();
    let counting = || stream.rows.iter().filter(|row| !row.is_doubtful);
    // The next row goes on from the last computed state, over its own text.
    for row in counting().filter(|row| row.start == end && row.has_text && row.seq > last.seq) {
        let text = read_text(conn, history, session, row.seq)?;
        if let Some(payload) = text.and_then(|text| payload(&text, label, row.start, row.end())) {
            let mut state = last.state.clone();
            state.update(&payload);
            if state == row.state {
                return Ok(run.len());
            }
        }
    }
    // A row that is there and in doubt says the same. Nothing but the same bytes
    // leads to the same state.
    let same = run.iter().rposition(|computed| {
        stream.rows.iter().any(|row| {
            row.is_doubtful
                && row.seq == computed.seq
                && row.start == computed.start
                && row.state == computed.state
        })
    });
    let same = same.map_or(0, |last| last + 1);
    // Nothing follows the newest records. Then the indexes have to name each of them,
    // in the place where the text says that it is.
    let is_newest =
        counting().all(|row| row.end() <= end) && stream.end.is_none_or(|known| known == end);
    let is_named = |computed: &Computed| {
        loss.rows.get(&computed.seq)
            == Some(&Named {
                stream: Some(label.to_owned()),
                end: Some(computed.state.len()),
            })
            && !loss.doubtful_rows.contains(&computed.seq)
    };
    let all_named = run[same..].iter().all(is_named);
    Ok(if rows_are_exact && is_newest && all_named {
        run.len()
    } else {
        same
    })
}

/// A module's own trim and the signed state of the cloud's copy keep the state at the
/// start of a stream as well. One of them is the start that was lost when the first
/// record goes on from there, or when the stream ends there.
fn compute_floors(
    conn: &Connection,
    session: Session,
    loss: &mut ChatLoss,
) -> rusqlite::Result<()> {
    if loss.floors.is_empty() {
        return Ok(());
    }
    let signed = match loss.upload.contains(CONFIRMED_STATE) {
        true => Vec::new(),
        false => signed_streams(conn, session)?,
    };
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    for (label, stream) in load(conn, session, loss)? {
        if !loss.floors.contains(&label) {
            continue;
        }
        let signed = signed.iter().find(|signed| signed.label == label);
        let signed = signed.and_then(|signed| {
            RunningSha256::from_parts(signed.sha_chaining, &signed.sha_tail, signed.floor)
        });
        let trim = retention::module_trim_state(conn, session, &label)?;
        for floor in trim.into_iter().chain(signed) {
            let first = stream.rows.iter().find(|row| row.start >= floor.len());
            let is_it = match first {
                None => stream.end == Some(floor.len()),
                Some(row) if row.start == floor.len() && row.has_text => {
                    let text = read_text(conn, &history, session, row.seq)?;
                    text.and_then(|text| payload(&text, &label, row.start, row.end()))
                        .is_some_and(|payload| {
                            let mut state = floor.clone();
                            state.update(&payload);
                            state == row.state
                        })
                }
                Some(_) => false,
            };
            if is_it {
                set_floor(conn, &history, session, &label, &floor)?;
                loss.floors.remove(&label);
                break;
            }
        }
    }
    Ok(())
}

/// Where everything else of the chat is whole, a stream ends with its last record.
/// An import from the cloud that was cut is the exception: the end then counts
/// records that aren't here yet.
fn compute_ends(conn: &Connection, session: Session, loss: &mut ChatLoss) -> rusqlite::Result<()> {
    if loss.ends.is_empty() || loss.upload.contains(CONFIRMED_STATE) {
        return Ok(());
    }
    let signed = signed_streams(conn, session)?;
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    for (label, stream) in load(conn, session, loss)? {
        if !loss.ends.contains(&label) || !stream.loose.is_empty() {
            continue;
        }
        let end = stream.rows.last().map_or(0, Row::end).max(stream.floor());
        if end == 0
            || signed
                .iter()
                .any(|signed| signed.label == label && signed.end > end)
        {
            continue;
        }
        set_end(conn, &history, session, &label, end)?;
        loss.ends.remove(&label);
    }
    Ok(())
}

/// The streams of the newest head that the cloud has confirmed.
pub(super) fn signed_streams(
    conn: &Connection,
    session: Session,
) -> rusqlite::Result<Vec<engram_core::commit::SessionStream>> {
    Ok(retention::confirmed_state(conn, session)?.map_or_else(Vec::new, |state| state.streams))
}

pub(super) fn set_end(
    conn: &Connection,
    history: &ResolvedHistory<'_>,
    session: Session,
    stream: &str,
    end: u64,
) -> rusqlite::Result<()> {
    let target = history.offsets.write()?;
    conn.execute(
        &format!(
            "INSERT INTO {} ON CONFLICT({}) DO UPDATE SET end_offset=excluded.end_offset",
            target.insert("session_ref,stream,end_offset", "?1,?2,?3"),
            target.key("stream")
        ),
        params![session, stream, sql_u64(end)?],
    )?;
    Ok(())
}

pub(super) fn set_floor(
    conn: &Connection,
    history: &ResolvedHistory<'_>,
    session: Session,
    stream: &str,
    floor: &RunningSha256,
) -> rusqlite::Result<()> {
    let target = history.floors.write()?;
    conn.execute(
        &format!(
            "INSERT INTO {} ON CONFLICT({}) DO UPDATE SET floor=excluded.floor,
                 sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
            target.insert(
                "session_ref,stream,floor,sha_chaining,sha_tail",
                "?1,?2,?3,?4,?5"
            ),
            target.key("stream")
        ),
        params![
            session,
            stream,
            sql_u64(floor.len())?,
            floor.chaining_value(),
            floor.tail()
        ],
    )?;
    Ok(())
}

pub(super) fn delete_stream(
    conn: &Connection,
    table: crate::session_history::HistoryTable<'_>,
    session: Session,
    stream: &str,
) -> rusqlite::Result<()> {
    let target = table.write()?;
    conn.execute(
        &format!(
            "DELETE FROM {} AS h WHERE {}h.session_ref=?1 AND h.stream=?2",
            target.table,
            target.filter("h")
        ),
        params![session, stream],
    )?;
    Ok(())
}
