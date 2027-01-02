//! What happens to a chat that misses something.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_store::repair::RepairRefusal;
use engram_core::session_index::RunningSha256;
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    failed,
    guarded::Settling,
    history::{self, Loose, Row, Stream, Streams, CONFIRMED_STATE},
    losses::{self, delete_numbers, ChatLoss, Losses, SEQUENCE_FLOORS},
    Counts, Session,
};
use crate::{
    get_unsigned, hub_cuts, resolve_history, retention, sql_u64, HistoryScope, ResolvedHistory,
};

/// The repair ended because a move, an archive, a restore or a replacement that isn't
/// finished needs a chat that misses something.
pub const CHAT_IS_BEING_MOVED: &str = "chat_is_being_moved";
/// The repair ended because a chat misses records here and nothing says any more where
/// its copy in the cloud begins. Records below that would vanish without a word.
pub const CLOUD_START_UNKNOWN: &str = "cloud_start_unknown";

const UPLOADED: &str = "writer_upload_watermarks";
const ROOTS: &str = "session_roots";
const FOLDED: &str = "writer_fold_watermarks";
const TAILS: &str = "session_cloud_tails";

pub(super) fn settle(
    conn: &Connection,
    mut losses: Losses,
    is_enrolled: bool,
    settling: &mut Settling,
    counts: &mut Counts,
) -> Result<(), RepairRefusal> {
    if losses.is_empty() {
        return Ok(());
    }
    losses.add_open_tables(conn).map_err(failed)?;
    if losses.history_is_open() {
        // Any chat can miss something. Most can show that they don't.
        for chat in losses::every_chat(conn).map_err(failed)? {
            losses.chats.entry(chat).or_default();
        }
    }
    let rows_are_exact = crate::session_history::ORIGINAL.index;
    let generated_rows = crate::session_history::GENERATED.index;
    let rows_are_exact =
        !losses.open.contains(rows_are_exact) && !losses.open.contains(generated_rows);
    let is_exact = !losses.history_is_open();
    // Older stores are repaired in their original schema before migrations run.
    let tail_table_exists = crate::has_session_ref_column(conn, TAILS).map_err(failed)?;
    for (session, loss) in std::mem::take(&mut losses.chats) {
        Chat {
            conn,
            session,
            loss,
            is_enrolled,
            tail_table_exists,
        }
        .settle(rows_are_exact, is_exact, settling, counts)?;
    }
    Ok(())
}

struct Chat<'a> {
    conn: &'a Connection,
    session: Session,
    loss: ChatLoss,
    is_enrolled: bool,
    tail_table_exists: bool,
}

impl Chat<'_> {
    fn settle(
        mut self,
        rows_are_exact: bool,
        is_exact: bool,
        settling: &mut Settling,
        counts: &mut Counts,
    ) -> Result<(), RepairRefusal> {
        let ended = |why: &'static str| Err(RepairRefusal::new(CHAT_IS_BEING_MOVED, None, why));
        if self.loss.other_copy {
            return ended("a copy of the chat that isn't in use misses something");
        }
        if self.loss.misses_history() && self.is_staged().map_err(failed)? {
            // Each change of a record here would also have to be told to the move.
            return ended("a move into this computer compares itself with this chat");
        }
        let came_back = history::restore(
            self.conn,
            self.session,
            &mut self.loss,
            rows_are_exact,
            is_exact,
        )
        .map_err(failed)?;
        let streams = history::load(self.conn, self.session, &self.loss).map_err(failed)?;
        let is_known = is_exact || self.shows_that_it_is_whole(&streams).map_err(failed)?;
        let misses_history = !is_known || self.misses_readable_history(&streams).map_err(failed)?;
        let misses_upload = !self.loss.upload.is_empty();
        let has_cloud_copy =
            (misses_history || misses_upload) && self.has_cloud_copy().map_err(failed)?;
        if self.tail_table_exists
            && (misses_history || self.loss.misses_history() || self.loss.upload.contains(TAILS))
        {
            // A note proves that the cloud accepted a tail, not that the
            // repaired database still holds its records. Verify the journal
            // again before activating the writer's lease.
            self.forget_tail_note().map_err(failed)?;
        }
        if !misses_history && !misses_upload {
            counts.restored += u64::from(came_back);
            return Ok(());
        }
        if self.is_being_moved().map_err(failed)? {
            return ended("something that isn't finished needs the chat");
        }
        // The upload state can say that an import from the cloud was cut. Without it,
        // the end of a stream can count records that never arrived.
        let has_arrived = streams.values().all(|stream| stream.is_whole(|_| true));
        if !misses_history && (has_arrived || !has_cloud_copy) {
            settling.chats.insert(self.session);
            self.forget_cloud().map_err(failed)?;
            counts.compared_with_cloud += 1;
            return Ok(());
        }
        if is_known
            && !misses_upload
            && self.misses_only_uploaded_texts(&streams).map_err(failed)?
        {
            self.forget_verified_head().map_err(failed)?;
            counts.texts_in_cloud += 1;
            return Ok(());
        }
        settling.chats.insert(self.session);
        if has_cloud_copy {
            self.leave_to_cloud(&streams, counts)
        } else {
            self.go_on_here(streams, counts).map_err(failed)
        }
    }

    fn is_staged(&self) -> rusqlite::Result<bool> {
        self.has_row("session_staged_live_revisions")
    }

    fn has_row(&self, table: &str) -> rusqlite::Result<bool> {
        self.conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE session_ref=?1)"),
            [self.session],
            |row| row.get(0),
        )
    }

    /// Whether something unfinished needs this chat's records: a cut, an import, an
    /// archive, a restore, a replacement of its cloud copy, or an earlier part that is
    /// held apart. The marks of a finished move stay and are in nobody's way.
    fn is_being_moved(&self) -> rusqlite::Result<bool> {
        Ok(
            !crate::container_replacement::finished_cloud_copy(self.conn, self.session)?
                || hub_cuts::held::needs_discard_check(self.conn, self.session)?
                || self.is_staged()?
                || hub_cuts::cut_fence(self.conn, self.session)?
                    .is_some_and(|(_, is_handed_off)| !is_handed_off)
                || hub_cuts::cleanup::is_needed(self.conn, self.session)?,
        )
    }

    fn number(&self, table: &str, column: &str) -> rusqlite::Result<Option<u64>> {
        self.conn
            .query_row(
                &format!("SELECT {column} FROM {table} WHERE session_ref=?1"),
                [self.session],
                |row| get_unsigned(row, 0),
            )
            .optional()
    }

    fn has_cloud_copy(&self) -> rusqlite::Result<bool> {
        Ok(self.has_container_copy()?
            || self.is_enrolled
                && self.tail_table_exists
                && !self.loss.upload.contains(TAILS)
                && self.conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_cloud_tails WHERE session_ref=?1
                         AND checked_instance IS NOT NULL)",
                    [self.session],
                    |row| row.get::<_, bool>(0),
                )?)
    }

    fn has_container_copy(&self) -> rusqlite::Result<bool> {
        Ok(self.is_enrolled
            && (self.loss.upload.contains(UPLOADED)
                || self.loss.upload.contains(ROOTS)
                || self.number(UPLOADED, "uploaded_through")?.unwrap_or(0) > 0
                || self.has_row(ROOTS)?))
    }

    /// Whether what is lost of the history lies above the start of its stream. What is
    /// below it is hidden, and nobody waits for it.
    fn misses_readable_history(&self, streams: &Streams) -> rusqlite::Result<bool> {
        let loss = &self.loss;
        if loss.sequence_floor || !loss.ends.is_empty() || !loss.floors.is_empty() {
            return Ok(true);
        }
        let is_hidden_row = |seq: u64| {
            let mut rows = streams
                .values()
                .flat_map(|stream| stream.rows.iter().map(move |row| (stream, row)));
            rows.any(|(stream, row)| row.seq == seq && row.end() <= stream.floor())
        };
        let is_hidden_name = |named: &losses::Named| match (&named.stream, named.end) {
            (Some(stream), Some(end)) => streams
                .get(stream)
                .is_some_and(|stream| end <= stream.floor()),
            _ => false,
        };
        let text_is_hidden =
            |seq: &u64| is_hidden_row(*seq) || loss.rows.get(seq).is_some_and(is_hidden_name);
        Ok(!(loss.rows.values().all(is_hidden_name) && loss.texts.iter().all(text_is_hidden)))
    }

    /// For a chat of which nobody knows whether it misses something.
    fn shows_that_it_is_whole(&self, streams: &Streams) -> rusqlite::Result<bool> {
        let in_cloud = self.in_cloud()?;
        Ok(streams.iter().all(|(label, stream)| {
            stream.loose.is_empty() && stream.is_whole(|row| in_cloud.has(label, row))
        }))
    }

    /// Which records the cloud's copy is known to have, and the clean-up of uploaded
    /// texts may already have deleted here.
    fn in_cloud(&self) -> rusqlite::Result<InCloud> {
        if !self.has_container_copy()?
            || self.loss.upload.contains(FOLDED)
            || self.loss.upload.contains(CONFIRMED_STATE)
        {
            return Ok(InCloud::default());
        }
        let signed = history::signed_streams(self.conn, self.session)?;
        Ok(InCloud {
            below: self.number(FOLDED, "retention_floor")?.unwrap_or(0),
            starts: signed
                .into_iter()
                .map(|stream| (stream.label, stream.floor))
                .collect(),
        })
    }

    /// The same state as after the clean-up of uploaded texts: each lost text has its
    /// row in the index, and readers fetch it from the cloud. That an upload has ended
    /// isn't enough. The next fold still needs the texts from its boundary on, and the
    /// cloud never had those below the start of its copy.
    fn misses_only_uploaded_texts(&self, streams: &Streams) -> rusqlite::Result<bool> {
        let loss = &self.loss;
        if loss.sequence_floor
            || !(loss.rows.is_empty() && loss.ends.is_empty() && loss.floors.is_empty())
        {
            return Ok(false);
        }
        let in_cloud = self.in_cloud()?;
        Ok(loss.texts.iter().all(|seq| {
            streams.iter().any(|(label, stream)| {
                stream.rows.iter().any(|row| {
                    row.seq == *seq && (row.end() <= stream.floor() || in_cloud.has(label, row))
                })
            })
        }))
    }

    /// Everything here stays. What was known about the cloud is forgotten, and the
    /// writer compares with the cloud before it writes. The chat isn't held here
    /// afterwards: a lost row can have said that another computer has taken it.
    ///
    /// A deletion that the cloud hasn't confirmed has to get there all the same, and
    /// nobody opens a deleted chat again. So it is queued anew, and the chat counts as
    /// one whose lease has run out. For such a chat the writer asks the cloud by itself,
    /// and it takes nothing that another computer holds.
    fn forget_cloud(&self) -> rusqlite::Result<()> {
        let waiting = self.waiting_deletions()?;
        hub_cuts::clear_cloud_records_of(self.conn, self.session, false)?;
        if waiting.is_empty() {
            return Ok(());
        }
        for (stream, target) in waiting {
            retention::request_floor(self.conn, self.session, &stream, target)?;
        }
        self.conn.execute(
            "INSERT INTO lease_state(session_ref,state,loss_cause,updated_at)
             VALUES(?1,'local_only','expired',unixepoch())",
            [self.session],
        )?;
        Ok(())
    }

    /// The streams that were deleted here, and up to where, as far as nothing says that
    /// the cloud has confirmed it.
    fn waiting_deletions(&self) -> rusqlite::Result<Vec<(String, u64)>> {
        if !self.has_cloud_copy()? || self.has_row("session_handed_off")? {
            return Ok(Vec::new());
        }
        let signed = match self.loss.upload.contains(CONFIRMED_STATE) {
            true => Vec::new(),
            false => history::signed_streams(self.conn, self.session)?,
        };
        let queue_is_lost = self.loss.upload.contains("session_trim_requests");
        let mut is_queued = self.conn.prepare(
            "SELECT EXISTS(SELECT 1 FROM session_trim_requests
                 WHERE session_ref=?1 AND stream=?2 AND requested_floor>=?3)",
        )?;
        let mut queued = Vec::new();
        for (stream, target) in self.deletions()? {
            let is_confirmed = signed
                .iter()
                .any(|signed| signed.label == stream && signed.floor >= target);
            let is_queued = queue_is_lost
                || is_queued.query_row(params![self.session, stream, sql_u64(target)?], |row| {
                    row.get(0)
                })?;
            if is_queued && !is_confirmed {
                queued.push((stream, target));
            }
        }
        Ok(queued)
    }

    fn deletions(&self) -> rusqlite::Result<Vec<(String, u64)>> {
        self.conn
            .prepare("SELECT stream,target FROM session_discard_requests WHERE session_ref=?1")?
            .query_map([self.session], |row| {
                Ok((row.get(0)?, get_unsigned(row, 1)?))
            })?
            .collect()
    }

    fn forget_verified_head(&self) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM session_verified_heads WHERE session_ref=?1",
            [self.session],
        )?;
        Ok(())
    }

    fn forget_tail_note(&self) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM session_cloud_tails WHERE session_ref=?1",
            [self.session],
        )?;
        Ok(())
    }

    /// The largest number that any record of the chat is known to have had.
    fn largest_number(&self, history: &ResolvedHistory<'_>) -> rusqlite::Result<u64> {
        let head: u64 = self
            .conn
            .query_row(&history.wal_head_sql(), [self.session], |row| {
                get_unsigned(row, 0)
            })?;
        let indexed: u64 = self.conn.query_row(
            &format!(
                "SELECT COALESCE(MAX(seq),0) FROM {} WHERE session_ref=?1",
                history.index
            ),
            [self.session],
            |row| get_unsigned(row, 0),
        )?;
        Ok(head
            .max(indexed)
            .max(self.loss.largest)
            .max(self.marks()?.unwrap_or(0)))
    }

    /// The largest number that the marks of uploads name. `None` when one of them
    /// is lost.
    fn marks(&self) -> rusqlite::Result<Option<u64>> {
        let signed = retention::confirmed_state(self.conn, self.session)?;
        let mut largest = signed.map_or(0, |state| state.last_seq);
        for (table, column) in [
            (UPLOADED, "uploaded_through"),
            (FOLDED, "covered_through"),
            ("pending_tail_claims", "last_seq"),
        ] {
            largest = largest.max(self.number(table, column)?.unwrap_or(0));
        }
        let lost = [
            CONFIRMED_STATE,
            UPLOADED,
            FOLDED,
            ROOTS,
            "session_cas_intents_v3",
        ];
        let is_lost = lost.iter().any(|table| self.loss.upload.contains(table));
        Ok((!is_lost).then_some(largest))
    }

    /// The chat then lies only in the cloud. It can be read, continued, deleted and
    /// moved from there, and the part that wrote it sends again what wasn't uploaded.
    fn leave_to_cloud(&self, streams: &Streams, counts: &mut Counts) -> Result<(), RepairRefusal> {
        if self.loss.upload.contains(CONFIRMED_STATE) {
            return Err(RepairRefusal::new(
                CLOUD_START_UNKNOWN,
                Some(CONFIRMED_STATE),
                "a chat misses records, and the start of its cloud copy is lost as well",
            ));
        }
        self.leave_to_cloud_inner(streams, counts).map_err(failed)
    }

    fn leave_to_cloud_inner(&self, streams: &Streams, counts: &mut Counts) -> rusqlite::Result<()> {
        let history = resolve_history(self.conn, HistoryScope::Live(self.session))?;
        let mut is_short = false;
        for signed in history::signed_streams(self.conn, self.session)? {
            let none = Stream::default();
            let stream = streams.get(&signed.label).unwrap_or(&none);
            let trim = retention::module_trim_state(self.conn, self.session, &signed.label)?;
            let from = stream.floor().max(trim.map_or(0, |trim| trim.len()));
            if signed.floor <= from {
                continue;
            }
            // The cloud's copy starts later than the one here. Nobody has the records
            // below its start, and nobody would send them again.
            let held = self.hold(&history, &signed.label, stream, from, signed.floor)?;
            hub_cuts::lost::record_adopted_floor(
                self.conn,
                self.session,
                &signed.label,
                signed.floor,
            )?;
            if held < signed.floor - from {
                hub_cuts::lost::record_damage(
                    self.conn,
                    self.session,
                    &signed.label,
                    signed.floor,
                )?;
                is_short = true;
            }
        }
        for table in [
            history.records,
            history.index,
            history.offsets,
            history.floors,
        ] {
            let target = table.write()?;
            self.conn.execute(
                &format!(
                    "DELETE FROM {} AS h WHERE {}h.session_ref=?1",
                    target.table,
                    target.filter("h")
                ),
                [self.session],
            )?;
        }
        self.conn.execute(
            "DELETE FROM session_local_only_floors WHERE session_ref=?1",
            [self.session],
        )?;
        self.keep_deletions(&history)?;
        self.forget_cloud()?;
        // The chat now has to look as on a computer that never had it. A number floor
        // would say that records were here: readers would take the chat for an empty one
        // instead of asking the cloud, and the import would look for records that are
        // gone, or leave a hole in the numbers that stops every later upload. No number
        // comes back by this for a record that the cloud has. The import brings all of
        // them in before anything can be written, and new numbers follow the last one.
        // This has to come last, because forgetting the cloud raises the floor.
        self.conn.execute(
            &format!("DELETE FROM {SEQUENCE_FLOORS} WHERE session_ref=?1"),
            [self.session],
        )?;
        counts.only_in_cloud += 1;
        counts.missing_earlier_part += u64::from(is_short);
        Ok(())
    }

    /// A stream that was deleted here starts where its deletion ends, as it did
    /// before. Otherwise a deletion that the cloud hasn't confirmed would be forgotten,
    /// and the deleted records would come back from there.
    fn keep_deletions(&self, history: &ResolvedHistory<'_>) -> rusqlite::Result<()> {
        for (stream, target) in self.deletions()? {
            let trim = retention::module_trim_state(self.conn, self.session, &stream)?;
            if let Some(trim) = trim.filter(|trim| trim.len() >= target) {
                history::set_floor(self.conn, history, self.session, &stream, &trim)?;
                history::set_end(self.conn, history, self.session, &stream, trim.len())?;
            }
        }
        Ok(())
    }

    /// Move the records of a stream that are still whole out of the chat's history and
    /// hold them apart, as an import does when the cloud's copy starts later. Each run
    /// of records without a gap becomes a part of its own, because a reader stops at the
    /// first gap. Returns how many bytes are held.
    fn hold(
        &self,
        history: &ResolvedHistory<'_>,
        label: &str,
        stream: &Stream,
        from: u64,
        through: u64,
    ) -> rusqlite::Result<u64> {
        let texts = stream
            .readable()
            .filter(|row| row.has_text)
            .map(|row| (row.start, row.end()));
        let loose: Vec<&Loose> = stream
            .loose
            .iter()
            .filter(|text| text.start >= from && text.end <= through)
            .collect();
        let mut pieces: Vec<(u64, u64)> = texts
            .chain(loose.iter().map(|text| (text.start, text.end)))
            .filter(|(start, end)| *start >= from && *end <= through && start < end)
            .collect();
        pieces.sort_unstable();
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for (start, end) in pieces {
            match runs.last_mut() {
                Some(run) if run.1 == start => run.1 = end,
                Some(run) if run.1 > start => {}
                _ => runs.push((start, end)),
            }
        }
        // Holding finds a text through its row in the index. These texts have none
        // that could be proven, so they get one without a state for that moment.
        for text in &loose {
            self.conn.execute(
                &format!(
                    "INSERT INTO {}",
                    history.index.write()?.insert(
                        "session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail",
                        "?1,?2,?3,?4,?5,zeroblob(32),zeroblob(?5%64)"
                    )
                ),
                params![
                    self.session,
                    sql_u64(text.seq)?,
                    label,
                    sql_u64(text.start)?,
                    sql_u64(text.end)?
                ],
            )?;
        }
        let mut ranges = Vec::new();
        for (nth, (start, end)) in runs.iter().enumerate() {
            let next = runs.get(nth + 1).map_or(through, |(start, _)| *start);
            ranges.push((label.to_owned(), *start, next, end - start));
        }
        hub_cuts::held::hold_unexplained(self.conn, self.session, &ranges)?;
        let loose = loose.iter().map(|text| text.seq);
        delete_numbers(self.conn, history.index, self.session, loose)?;
        Ok(runs.iter().map(|(start, end)| end - start).sum())
    }

    /// The chat has no copy in the cloud, so what is readable here can be the last one.
    fn go_on_here(mut self, mut streams: Streams, counts: &mut Counts) -> rusqlite::Result<()> {
        let history = resolve_history(self.conn, HistoryScope::Live(self.session))?;
        let largest = self.largest_number(&history)?;
        let mut first_gone = None;
        while let Some(seq) = self.first_of_lost_end(&streams) {
            self.go_back(&history, &streams, seq)?;
            first_gone = Some(first_gone.map_or(seq, |gone: u64| gone.min(seq)));
            self.loss.texts.retain(|lost| *lost < seq);
            self.loss.rows.retain(|lost, _| *lost < seq);
            self.loss.ends.clear();
            streams = history::load(self.conn, self.session, &self.loss)?;
        }
        let mut is_short = false;
        for (label, stream) in &streams {
            let Some(floor) = behind_last_gap(stream) else {
                continue;
            };
            self.hold(&history, label, stream, stream.floor(), floor.len())?;
            history::set_floor(self.conn, &history, self.session, label, &floor)?;
            hub_cuts::lost::record_damage(self.conn, self.session, label, floor.len())?;
            is_short = true;
        }
        if first_gone.is_none() && !is_short {
            // The lost rows said nothing that the rest doesn't say as well.
            if self.loss.sequence_floor {
                hub_cuts::raise_sequence_floor(self.conn, self.session, largest)?;
            }
            if !self.loss.upload.is_empty() {
                self.forget_cloud()?;
            }
            counts.restored += 1;
            return Ok(());
        }
        let was_used = match first_gone {
            Some(seq) => self.is_number_used(seq)?,
            None => false,
        };
        // Claims and plans of uploads name records that have gone.
        self.forget_cloud()?;
        if first_gone.is_some() {
            self.settle_numbers(&history, largest, was_used)?;
            counts.sent_again += 1;
        }
        counts.missing_earlier_part += u64::from(is_short);
        Ok(())
    }

    /// The number of the first record that is missing at the end of a stream, where
    /// nothing whole follows.
    fn first_of_lost_end(&self, streams: &Streams) -> Option<u64> {
        let mut first: Option<u64> = None;
        let mut found = |seq: u64| first = Some(first.map_or(seq, |first| first.min(seq)));
        let mut placed = BTreeSet::new();
        let whole: BTreeSet<u64> = streams
            .values()
            .flat_map(Stream::readable)
            .filter(|row| row.has_text)
            .map(|row| row.seq)
            .collect();
        // Of a record about which nothing is known but its stream, the smallest number
        // that no readable record of the chat has. Smaller ones than all of these were
        // trimmed.
        let first_free = |above: u64| {
            let mut seq = whole.first().map_or(1, |first| (above + 1).max(*first));
            while whole.contains(&seq) {
                seq += 1;
            }
            seq
        };
        for (label, stream) in streams {
            let last_whole = stream.readable().filter(|row| row.has_text).last();
            let (whole_end, whole_seq) =
                last_whole.map_or((stream.floor(), 0), |row| (row.end(), row.seq));
            let named = self
                .loss
                .rows
                .iter()
                .filter(|(_, named)| named.stream.as_ref() == Some(label));
            let without_text = stream.readable().filter(|row| !row.has_text);
            placed.extend(stream.rows.iter().map(|row| row.seq));
            placed.extend(named.clone().map(|(seq, _)| *seq));
            let mut behind: Vec<u64> = named
                .filter(|(_, named)| named.end.is_none_or(|end| end > whole_end))
                .map(|(seq, _)| *seq)
                .collect();
            behind.extend(
                without_text
                    .filter(|row| row.end() > whole_end)
                    .map(|row| row.seq),
            );
            let ends_here = match stream.end {
                Some(end) => end <= whole_end,
                // The end is lost, and only complete names could say what it was.
                None => self.loss.rows.values().all(|named| named.end.is_some()),
            };
            match behind.into_iter().min() {
                Some(seq) => found(seq),
                None if ends_here => {}
                None => found(first_free(whole_seq)),
            }
        }
        // Nothing says to which stream these belonged, or whether anything followed.
        let unplaced = self.loss.texts.iter().filter(|seq| !placed.contains(seq));
        let unnamed = self
            .loss
            .rows
            .iter()
            .filter(|(_, named)| named.stream.is_none());
        unplaced
            .copied()
            .chain(unnamed.map(|(seq, _)| *seq))
            .for_each(&mut found);
        first
    }

    /// The state of the chat just before the record `seq`, over all of its streams.
    /// The part that wrote it sees that less is here and sends the rest again.
    fn go_back(
        &self,
        history: &ResolvedHistory<'_>,
        streams: &Streams,
        seq: u64,
    ) -> rusqlite::Result<()> {
        for table in [history.records, history.index] {
            let target = table.write()?;
            self.conn.execute(
                &format!(
                    "DELETE FROM {} AS h WHERE {}h.session_ref=?1 AND h.seq>=?2",
                    target.table,
                    target.filter("h")
                ),
                params![self.session, sql_u64(seq)?],
            )?;
        }
        for (label, stream) in streams {
            let last = stream.rows.iter().filter(|row| row.seq < seq).map(Row::end);
            // What a module has trimmed doesn't come back, so a stream never ends
            // below its start.
            let end = last.max().unwrap_or(0).max(stream.floor());
            if end > 0 {
                history::set_end(self.conn, history, self.session, label, end)?;
            } else {
                for table in [history.offsets, history.floors] {
                    history::delete_stream(self.conn, table, self.session, label)?;
                }
                // The stream begins anew and misses nothing any more.
                hub_cuts::lost::forget(self.conn, self.session, label)?;
                self.conn.execute(
                    "DELETE FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2",
                    params![self.session, label],
                )?;
            }
        }
        Ok(())
    }

    /// Whether the cloud can have seen a record of this chat with this number or a
    /// higher one, for example before an earlier enrollment ended.
    fn is_number_used(&self, seq: u64) -> rusqlite::Result<bool> {
        let floor = self.number(SEQUENCE_FLOORS, "floor")?.unwrap_or(0);
        let may_have_sent = self.has_row("session_cas_intents_v3")?;
        Ok(self.loss.sequence_floor
            || floor >= seq
            || may_have_sent
            || self.marks()?.is_none_or(|marks| marks >= seq))
    }

    /// The numbers of the records that went are given again, unless they may have been
    /// used in the cloud and the chat can do without them. It can when one of its
    /// streams starts above 0: only then does a first upload accept a hole in the
    /// numbers. Otherwise a hole would keep the chat from ever being uploaded. When an
    /// old copy in the cloud has other records under these numbers, the comparison with
    /// it says so, record by record, before anything counts as uploaded.
    fn settle_numbers(
        &self,
        history: &ResolvedHistory<'_>,
        largest: u64,
        was_used: bool,
    ) -> rusqlite::Result<()> {
        let accepts_a_hole: bool = self.conn.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE session_ref=?1 AND floor>0)",
                history.floors
            ),
            [self.session],
            |row| row.get(0),
        )?;
        if was_used && accepts_a_hole {
            return hub_cuts::raise_sequence_floor(self.conn, self.session, largest);
        }
        let last: u64 = self.conn.query_row(
            &format!(
                "SELECT MAX(COALESCE((SELECT MAX(seq) FROM {} WHERE session_ref=?1),0),
                            COALESCE((SELECT MAX(seq) FROM {} WHERE session_ref=?1),0))",
                history.records, history.index
            ),
            [self.session],
            |row| get_unsigned(row, 0),
        )?;
        self.conn.execute(
            "UPDATE session_sequence_floors SET floor=?2 WHERE session_ref=?1",
            params![self.session, sql_u64(last)?],
        )?;
        Ok(())
    }
}

/// The state behind the last gap of a stream, which is where it can go on. That is the
/// end of the first row after the gap. When only a text is missing, its own row is the
/// first one.
fn behind_last_gap(stream: &Stream) -> Option<RunningSha256> {
    let mut behind = None;
    let mut at = stream.floor();
    for row in stream.readable() {
        if row.start != at || !row.has_text {
            behind = Some(row.state.clone());
        }
        at = row.end();
    }
    behind
}

/// What the cloud's copy of a chat is known to have.
#[derive(Default)]
struct InCloud {
    /// The clean-up deletes texts with smaller numbers.
    below: u64,
    /// Where the copy's streams start, if not at 0.
    starts: BTreeMap<String, u64>,
}

impl InCloud {
    fn has(&self, label: &str, row: &Row) -> bool {
        row.seq < self.below && row.end() > self.starts.get(label).copied().unwrap_or(0)
    }
}
