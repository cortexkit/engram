use std::io::Read;

use super::*;

pub(super) const CHUNK_PAYLOAD: usize = 16 * 1024 * 1024;
const LOCAL_WAL_PAGE: i64 = 256;

type Floor = (u64, Vec<u8>, Vec<u8>);

pub(super) struct Record {
    pub(super) seq: u64,
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) raw: Vec<u8>,
    pub(super) chaining: [u8; 32],
    pub(super) tail: Vec<u8>,
}

pub(super) struct SpoolRecords<'a, 'b, R> {
    item: &'a HubImportItem<'b>,
    reader: R,
    running: RunningSha256,
    header: Vec<u8>,
    max_record_bytes: usize,
    next: usize,
}

fn invalid_spool() -> rusqlite::Error {
    store_conflict("verify_failed")
}

impl<'a, 'b, R: Read> SpoolRecords<'a, 'b, R> {
    fn new(
        item: &'a HubImportItem<'b>,
        reader: R,
        max_record_bytes: usize,
    ) -> rusqlite::Result<Self> {
        let running = RunningSha256::from_parts(item.chaining, item.tail, item.floor)
            .ok_or_else(invalid_spool)?;
        let mut header = b"ESR1".to_vec();
        header.push(u8::try_from(item.stream.len()).map_err(|_| invalid_spool())?);
        header.extend_from_slice(item.stream.as_bytes());
        Ok(Self {
            item,
            reader,
            running,
            header,
            max_record_bytes,
            next: 0,
        })
    }

    fn payload_len(&self, end: u64) -> rusqlite::Result<u32> {
        end.checked_sub(self.running.len())
            .and_then(|len| u32::try_from(len).ok())
            .ok_or_else(invalid_spool)
    }

    fn read_record(&mut self, payload: u32, raw: &mut Vec<u8>) -> rusqlite::Result<()> {
        let header_len = self.header.len() + 12;
        let record_len = header_len
            .checked_add(payload as usize)
            .filter(|&len| len <= self.max_record_bytes)
            .ok_or_else(invalid_spool)?;
        raw.clear();
        raw.extend_from_slice(&self.header);
        raw.extend_from_slice(&self.running.len().to_le_bytes());
        raw.extend_from_slice(&payload.to_le_bytes());
        raw.resize(record_len, 0);
        self.reader
            .read_exact(&mut raw[header_len..])
            .map_err(io_import_error)?;
        self.running.update(&raw[header_len..]);
        self.next += 1;
        Ok(())
    }

    fn finish(&mut self) -> rusqlite::Result<()> {
        if self.reader.read(&mut [0]).map_err(io_import_error)? != 0
            || self.running.len() != self.item.end_offset
            || self.running.finish() != self.item.digest
        {
            return Err(invalid_spool());
        }
        Ok(())
    }

    pub(super) fn chunk(&mut self) -> rusqlite::Result<(Vec<Record>, bool)> {
        self.chunk_accounting_for(0)
    }

    pub(super) fn staged_chunk(&mut self) -> rusqlite::Result<(Vec<Record>, bool)> {
        self.chunk_accounting_for(self.header.len() + 12 + super::staged::RECORD_ROW_OVERHEAD)
    }

    fn chunk_accounting_for(&mut self, overhead: usize) -> rusqlite::Result<(Vec<Record>, bool)> {
        let mut records = Vec::new();
        let mut bytes = 0usize;
        while let Some(&(seq, end)) = self.item.records.get(self.next) {
            let start = self.running.len();
            let payload = self.payload_len(end)?;
            let size = (payload as usize).saturating_add(overhead);
            if !records.is_empty() && bytes.saturating_add(size) > CHUNK_PAYLOAD {
                return Ok((records, false));
            }
            let mut raw = Vec::new();
            self.read_record(payload, &mut raw)?;
            bytes += size;
            records.push(Record {
                seq,
                start,
                end,
                raw,
                chaining: self.running.chaining_value(),
                tail: self.running.tail().to_vec(),
            });
        }
        self.finish()?;
        Ok((records, true))
    }
}

#[derive(PartialEq, Eq)]
struct Fingerprint {
    head: u64,
    count: u64,
    max_seq: Option<u64>,
    floor: Option<Floor>,
    /// The floor in the last signed cloud commit.
    signed: Option<Floor>,
    end: Option<u64>,
}

impl Fingerprint {
    /// Whether this computer has records of the session, or had some.
    fn session_known(&self) -> bool {
        self.head > 0 || self.end.is_some() || self.floor.is_some()
    }

    fn read(
        conn: &rusqlite::Connection,
        history: &ResolvedHistory<'_>,
        item: &HubImportItem<'_>,
    ) -> rusqlite::Result<Self> {
        let HistoryTables { index, offsets, .. } = *history;
        let session = item.session_ref;
        let label = item.stream;
        let head = conn.query_row(&history.wal_head_sql(), params![session], |r| {
            get_unsigned(r, 0)
        })?;
        let (count, max_seq) = conn.query_row(
            &format!("SELECT COUNT(*),MAX(seq) FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset>?3"),
            params![session, label, sql_u64(item.floor)?],
            |r| Ok((get_unsigned(r, 0)?, get_optional_unsigned(r, 1)?)),
        )?;
        let floor = retention::floor_state_in(conn, history, session, label)?;
        let signed = retention::signed_floor_state(conn, session, label)?;
        let end = conn
            .query_row(
                &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
                params![session, label],
                |r| get_unsigned(r, 0),
            )
            .optional()?;
        Ok(Self {
            head,
            count,
            max_seq,
            floor,
            signed,
            end,
        })
    }
}

fn is_pending(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    item: &HubImportItem<'_>,
) -> rusqlite::Result<bool> {
    if !takeover_live(conn, id)? || receiver_fence(conn, item.session_ref)? != Some(id) {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_hub_takeover_streams WHERE cut_id=?1 AND object_index=?2 AND state='pending')",
        params![id, sql_u64(item.index)?], |r| r.get(0),
    )
}

fn stream_empty_at_start(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &HubImportItem<'_>,
    before: &Fingerprint,
) -> rusqlite::Result<bool> {
    if before.end.is_some() || before.floor.is_some() {
        return Ok(false);
    }
    let indexed: bool = conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {} WHERE session_ref=?1 AND stream=?2)",
            history.index
        ),
        params![item.session_ref, item.stream],
        |r| r.get(0),
    )?;
    if indexed {
        return Ok(false);
    }
    let mut empty = true;
    visit_unindexed_wal(conn, item.session_ref, |_, frame| {
        empty &= frame.stream != item.stream;
        Ok(())
    })?;
    Ok(empty)
}

fn overlap_conflict() -> rusqlite::Error {
    store_conflict("cut_import_conflict")
}

fn history_changed() -> rusqlite::Error {
    // Store errors (unlike an overlap refusal) leave the job running for retry.
    index_error("local history changed during hub takeover import")
}

struct Overlap {
    local_floor: u64,
    /// The stream starts later here than in the sealed copy.
    reopen: bool,
    local_end: u64,
    unindexed_prefix: BTreeSet<u64>,
    discard_prefix: bool,
    found_floor: bool,
    matches: u64,
}

impl Overlap {
    fn new(item: &HubImportItem<'_>, before: &Fingerprint) -> Self {
        let local_floor = before.floor.as_ref().map_or(0, |f| f.0);
        Self {
            local_floor,
            // Whatever raised the floor here (a trim, a deletion, or a cloud
            // backup that ended with the only copy of the older part), a person
            // brings the stream back now, and its module goes on with what was
            // sealed. The history up to the local floor is still compared.
            reopen: local_floor > item.floor,
            local_end: before.end.unwrap_or(0).max(local_floor),
            unindexed_prefix: BTreeSet::new(),
            discard_prefix: false,
            found_floor: local_floor <= item.floor,
            matches: 0,
        }
    }

    fn check_unindexed(
        &mut self,
        item: &HubImportItem<'_>,
        seq: u64,
        raw: &[u8],
    ) -> rusqlite::Result<()> {
        let Some(frame) = parse_unindexed_wal_frame(raw)? else {
            return Ok(());
        };
        if frame.stream != item.stream {
            return Ok(());
        }
        let end = frame
            .offset
            .checked_add(frame.payload.len() as u64)
            .ok_or_else(overlap_conflict)?;
        self.local_end = self.local_end.max(end);
        if end > item.floor {
            let i = item
                .records
                .binary_search_by_key(&seq, |&(seq, _)| seq)
                .map_err(|_| overlap_conflict())?;
            let start = if i == 0 {
                item.floor
            } else {
                item.records[i - 1].1
            };
            if frame.offset != start || end != item.records[i].1 {
                return Err(overlap_conflict());
            }
        } else {
            self.unindexed_prefix.insert(seq);
        }
        Ok(())
    }

    fn check_local_page(
        &mut self,
        conn: &rusqlite::Connection,
        history: &ResolvedHistory<'_>,
        item: &HubImportItem<'_>,
        mut after: i64,
    ) -> rusqlite::Result<Option<i64>> {
        let HistoryTables {
            index,
            records: records_table,
            ..
        } = *history;
        // Old WAL rows may lack an index. Page through keys and sizes first so
        // even verifying those rows never holds a long read snapshot.
        let mut page = conn.prepare_cached(&format!(
            "SELECT w.seq, CASE WHEN NOT EXISTS (
                 SELECT 1 FROM {index} i WHERE i.session_ref=w.session_ref AND i.seq=w.seq
             ) THEN length(w.bytes) END
             FROM {records_table} w WHERE w.session_ref=?1 AND w.seq>?2 ORDER BY w.seq LIMIT ?3"
        ))?;
        let mut rows = page.query(params![item.session_ref, after, LOCAL_WAL_PAGE])?;
        let mut wal = conn.prepare_cached(&format!(
            "SELECT bytes FROM {records_table} WHERE session_ref=?1 AND seq=?2"
        ))?;
        let mut bytes = 0usize;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            if let Some(len) = get_optional_unsigned::<usize>(row, 1)? {
                if bytes != 0 && bytes.saturating_add(len) > CHUNK_PAYLOAD {
                    return Ok(Some(after));
                }
                let raw: Vec<u8> = wal.query_row(params![item.session_ref, seq], |r| r.get(0))?;
                self.check_unindexed(item, get_unsigned(row, 0)?, &raw)?;
                bytes += len;
            }
            after = seq;
            count += 1;
        }
        Ok((count == LOCAL_WAL_PAGE).then_some(after))
    }

    fn check_local_end(
        &mut self,
        conn: &rusqlite::Connection,
        history: &ResolvedHistory<'_>,
        item: &HubImportItem<'_>,
    ) -> rusqlite::Result<()> {
        if self.local_end > item.end_offset {
            return Err(overlap_conflict());
        }
        // The sender can trim past the receiver's entire copy. Compare a
        // nonzero sender floor only when local history continues beyond it.
        self.discard_prefix = self.local_end <= item.floor && item.floor > 0;
        if self.local_end > item.floor && self.local_floor <= item.floor && item.floor > 0 {
            let (_, chaining, tail) = retention::indexed_state_in(
                conn,
                history,
                item.session_ref,
                item.stream,
                item.floor,
            )?
            .ok_or_else(overlap_conflict)?;
            if chaining.as_slice() != item.chaining || tail != item.tail {
                return Err(overlap_conflict());
            }
        }
        Ok(())
    }

    fn check_chunk(
        &mut self,
        conn: &rusqlite::Connection,
        history: &ResolvedHistory<'_>,
        item: &HubImportItem<'_>,
        floor: Option<&Floor>,
        records: &[Record],
    ) -> rusqlite::Result<()> {
        let HistoryTables {
            index,
            records: records_table,
            ..
        } = *history;
        let mut indexed = conn.prepare_cached(
            &format!("SELECT stream,start_offset,end_offset,sha_chaining,sha_tail FROM {index} WHERE session_ref=?1 AND seq=?2"),
        )?;
        let mut held = conn.prepare_cached(&format!(
            "SELECT bytes=?3 FROM {records_table} WHERE session_ref=?1 AND seq=?2"
        ))?;
        for record in records {
            let indexed_match = indexed
                .query_row(params![item.session_ref, sql_u64(record.seq)?], |r| {
                    let same_stream = r.get::<_, String>(0)? == item.stream;
                    let local_record_end = get_unsigned::<u64>(r, 2)?;
                    if self.discard_prefix && same_stream && local_record_end <= item.floor {
                        return Ok(None);
                    }
                    Ok(Some(
                        same_stream
                            && get_unsigned::<u64>(r, 1)? == record.start
                            && local_record_end == record.end
                            && r.get::<_, Vec<u8>>(3)? == record.chaining
                            && r.get::<_, Vec<u8>>(4)? == record.tail,
                    ))
                })
                .optional()?;
            match indexed_match {
                // The sequence becomes free once the obsolete prefix is removed.
                Some(None) => continue,
                None if self.discard_prefix && self.unindexed_prefix.contains(&record.seq) => {
                    continue
                }
                Some(Some(false)) => return Err(overlap_conflict()),
                Some(Some(true)) => self.matches += 1,
                None => {}
            }
            if held
                .query_row(
                    params![item.session_ref, sql_u64(record.seq)?, record.raw],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?
                == Some(false)
            {
                return Err(overlap_conflict());
            }
            if !self.found_floor && record.end == self.local_floor {
                let (_, chaining, tail) = floor.ok_or_else(overlap_conflict)?;
                if chaining.as_slice() != record.chaining || *tail != record.tail {
                    return Err(overlap_conflict());
                }
                self.found_floor = true;
            }
        }
        Ok(())
    }

    fn apply_prefix(
        &self,
        conn: &rusqlite::Connection,
        history: &ResolvedHistory<'_>,
        item: &HubImportItem<'_>,
        before: &Fingerprint,
    ) -> rusqlite::Result<()> {
        let HistoryTables {
            records: records_table,
            index,
            floors,
            ..
        } = *history;
        let session = item.session_ref;
        let label = item.stream;
        if self.discard_prefix {
            // Keep the allocator from reusing a sequence held by a discarded row.
            raise_sequence_floor(conn, session, before.head)?;
            let wal = records_table.write()?;
            let index_target = index.write()?;
            conn.execute(
                &format!("DELETE FROM {} WHERE {}session_ref=?1 AND seq IN (
                     SELECT seq FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset<=?3)", wal.table, wal.filter(wal.table)),
                params![session, label, sql_u64(item.floor)?],
            )?;
            conn.execute(
                &format!(
                    "DELETE FROM {} WHERE {}session_ref=?1 AND stream=?2 AND end_offset<=?3",
                    index_target.table,
                    index_target.filter(index_target.table)
                ),
                params![session, label, sql_u64(item.floor)?],
            )?;
            let mut delete = conn.prepare_cached(&format!(
                "DELETE FROM {} WHERE {}session_ref=?1 AND seq=?2",
                wal.table,
                wal.filter(wal.table)
            ))?;
            for &seq in &self.unindexed_prefix {
                delete.execute(params![session, sql_u64(seq)?])?;
            }
        }
        if self.reopen {
            // Should this import be aborted, a stream that was deleted here
            // gets rid of the imported records again. The deletion waits while
            // the import holds the container.
            retention::restart_discard(conn, session, label)?;
        }
        let install_floor = item.floor > self.local_floor
            || (self.discard_prefix
                && before.floor.as_ref().is_some_and(|(_, chaining, tail)| {
                    chaining.as_slice() != item.chaining || tail != item.tail
                }));
        if install_floor {
            let floor = floors.write()?;
            conn.execute(
                &format!("INSERT INTO {} ON CONFLICT({}) DO UPDATE SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
                    floor.insert("session_ref,stream,floor,sha_chaining,sha_tail", "?1,?2,?3,?4,?5"), floor.key("stream")),
                params![session, label, sql_u64(item.floor)?, item.chaining, item.tail],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream) VALUES(?1,?2)",
                params![session, label],
            )?;
        }
        Ok(())
    }
}

/// All records are here: let the stream start where the sealed copy does, and
/// take back its deletion and its trims.
///
/// The last signed cloud commit can still have a higher floor. Accepting the
/// import then drops this session's cloud records, see `floors_below_cloud`.
fn reopen_stream(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &HubImportItem<'_>,
    signed: Option<&Floor>,
) -> rusqlite::Result<()> {
    let floors = history.floors.write()?;
    let session = item.session_ref;
    let label = item.stream;
    if item.floor == 0 {
        conn.execute(
            &format!(
                "DELETE FROM {} WHERE {}session_ref=?1 AND stream=?2",
                floors.table,
                floors.filter(floors.table)
            ),
            params![session, label],
        )?;
    } else {
        conn.execute(
            &format!(
                "UPDATE {} SET floor=?3,sha_chaining=?4,sha_tail=?5
             WHERE {}session_ref=?1 AND stream=?2",
                floors.table,
                floors.filter(floors.table)
            ),
            params![
                session,
                label,
                sql_u64(item.floor)?,
                item.chaining,
                item.tail
            ],
        )?;
    }
    conn.execute(
        if item.floor == 0 || signed.is_some_and(|signed| signed.0 == item.floor) {
            "DELETE FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2"
        } else {
            "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream) VALUES(?1,?2)"
        },
        params![session, label],
    )?;
    retention::forget_module_trim(conn, session, label, item.floor)?;
    retention::forget_discard(conn, session, label, item.floor)
}

/// Whether an import brought back a part that the last signed cloud commit no
/// longer has. The floors in a cloud container never go down, so going on with
/// that container would hide the part again.
pub(super) fn floors_below_cloud(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    let Some(signed) = retention::confirmed_state(conn, session)? else {
        return Ok(false);
    };
    for stream in &signed.streams {
        let floor = retention::floor_state(conn, session, &stream.label)?.map_or(0, |f| f.0);
        if floor < stream.floor {
            return Ok(true);
        }
    }
    Ok(false)
}

fn write_chunk(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    item: &HubImportItem<'_>,
    local_floor: u64,
    records: &[Record],
) -> rusqlite::Result<bool> {
    let HistoryTables {
        records: records_table,
        index,
        ..
    } = *history;
    let mut wal = conn.prepare_cached(&format!(
        "INSERT OR IGNORE INTO {}",
        records_table
            .write()?
            .insert("session_ref,seq,bytes", "?1,?2,?3")
    ))?;
    let target = index.write()?;
    let mut index = conn.prepare_cached(&format!(
        "INSERT INTO {} ON CONFLICT({}) DO NOTHING",
        target.insert(
            "session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail",
            "?1,?2,?3,?4,?5,?6,?7"
        ),
        target.key("seq")
    ))?;
    let mut wrote = false;
    for r in records.iter().filter(|r| r.end > local_floor) {
        let session = item.session_ref;
        let seq = sql_u64(r.seq)?;
        wrote |= wal.execute(params![session, seq, r.raw])? != 0;
        wrote |= index.execute(params![
            session,
            seq,
            item.stream,
            sql_u64(r.start)?,
            sql_u64(r.end)?,
            r.chaining,
            r.tail
        ])? != 0;
    }
    Ok(wrote)
}

fn publish_stream(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    id: [u8; 16],
    item: &HubImportItem<'_>,
    name: Option<&str>,
) -> rusqlite::Result<()> {
    let offsets = history.offsets.write()?;
    conn.execute(
        &format!(
            "INSERT INTO {} ON CONFLICT({}) DO UPDATE SET end_offset=excluded.end_offset",
            offsets.insert("session_ref,stream,end_offset", "?1,?2,?3"),
            offsets.key("stream")
        ),
        params![item.session_ref, item.stream, sql_u64(item.end_offset)?],
    )?;
    // The source can have gone further in another stream. If the import is aborted
    // before it gets there, a session that stays writable must not skip sequences,
    // because uploads need them without a gap. Accepting raises the floor in any case.
    let was_whole: bool = conn.query_row(
        "SELECT COALESCE(end_before>=?3,0) FROM session_hub_takeover_streams WHERE cut_id=?1 AND object_index=?2",
        params![id, sql_u64(item.index)?, sql_u64(item.end_offset)?],
        |r| r.get(0),
    )?;
    if !was_whole {
        raise_sequence_floor(conn, item.session_ref, item.seq_head)?;
    }
    lost::forget(conn, item.session_ref, item.stream)?;
    if let Some(name) = name {
        record_receipt(conn, id, name)?;
    }
    conn.execute("UPDATE session_hub_takeover_streams SET state='imported' WHERE cut_id=?1 AND object_index=?2", params![id, sql_u64(item.index)?])?;
    conn.execute("UPDATE session_hub_takeover_jobs SET failure_index=NULL,failure_code=NULL,failure_detail=NULL
                  WHERE cut_id=?1 AND failure_code='receiver_disk_full' AND failure_index=?2", params![id, sql_u64(item.index)?])?;
    conn.execute(
        "UPDATE session_hub_takeover_jobs SET phase='taken' WHERE cut_id=?1 AND NOT EXISTS (
                  SELECT 1 FROM session_hub_takeover_streams WHERE cut_id=?1 AND state='pending')",
        params![id],
    )?;
    Ok(())
}

/// The sessions of an aborted import, of which at least one stream was begun.
#[derive(Default)]
pub(super) struct AbortedSessions {
    /// A stream was missing or shorter here before. What is here now can be half a
    /// session, so it must not become writable.
    pub(super) extended: BTreeSet<[u8; 16]>,
    /// Every begun stream already reached its end here. They stay as they were.
    pub(super) unextended: BTreeSet<[u8; 16]>,
}

pub(super) fn abort_imported_sessions(
    conn: &rusqlite::Connection,
    job: &HubTakeover,
) -> rusqlite::Result<AbortedSessions> {
    let mut streams = conn.prepare(
        "SELECT state='pending' AND started=1,end_before FROM session_hub_takeover_streams WHERE cut_id=?1 ORDER BY object_index",
    )?;
    let streams = streams
        .query_map(params![job.id], |r| {
            Ok((r.get::<_, bool>(0)?, get_optional_unsigned::<u64>(r, 1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut sessions = AbortedSessions::default();
    for ((item, &imported), (partial, end_before)) in
        job.items.iter().zip(&job.imported).zip(streams)
    {
        if partial {
            let HistoryTables { offsets, index, .. } =
                resolve_history(conn, HistoryScope::Cut(item.session_ref, job.id))?;
            let offsets = offsets.write()?;
            // The receiver keeps a read-only copy on abort. Publish only the
            // actual end, never the unreceived end from the manifest. A stream
            // that was cut off or deleted here keeps its old end, which can be
            // above what arrived.
            conn.execute(
                &format!(
                    "INSERT INTO {}
                 SELECT {} FROM {index} WHERE session_ref=?1 AND stream=?2
                 HAVING COUNT(*)>0
                 ON CONFLICT({}) DO UPDATE SET end_offset=MAX(end_offset,excluded.end_offset)",
                    offsets.columns("session_ref,stream,end_offset"),
                    offsets.values("?1,?2,MAX(end_offset)"),
                    offsets.key("stream")
                ),
                params![item.session_ref, item.stream],
            )?;
        }
        if imported || partial {
            if end_before.is_some_and(|end| end >= item.end_offset) {
                sessions.unextended.insert(item.session_ref);
            } else {
                sessions.extended.insert(item.session_ref);
            }
        }
    }
    sessions
        .unextended
        .retain(|session| !sessions.extended.contains(session));
    Ok(sessions)
}

impl EngramStoreError {
    pub fn is_sqlite_disk_full(&self) -> bool {
        match self {
            Self::Db(error) => error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull),
            Self::Store(StoreError::StorageFull(_)) => true,
            _ => false,
        }
    }
}

impl EngramStore {
    fn read_import<T>(
        &self,
        id: [u8; 16],
        session: [u8; 16],
        f: impl FnOnce(&rusqlite::Connection, &ResolvedHistory<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        // Keep the typed refusal across the store's backend-error conversion.
        Ok(self.inner.with_read_snapshot(|conn| {
            Ok(resolve_history(conn, HistoryScope::Cut(session, id))
                .and_then(|history| f(conn, &history)))
        })??)
    }

    fn authenticate_and_check_overlap(
        &self,
        id: [u8; 16],
        item: &HubImportItem<'_>,
        before: &Fingerprint,
        mut spool: SpoolRecords<'_, '_, impl Read>,
    ) -> Result<Overlap, EngramStoreError> {
        let mut overlap = Overlap::new(item, before);
        let mut checked = (|| {
            let mut after = Some(-1);
            while let Some(cursor) = after {
                after = self.read_import(id, item.session_ref, |conn, history| {
                    overlap.check_local_page(conn, history, item, cursor)
                })?;
            }
            self.read_import(id, item.session_ref, |conn, history| {
                overlap.check_local_end(conn, history, item)
            })
        })();
        // Even after a local conflict, finish authenticating the input. Bad
        // ciphertext or digest is a different failure from a valid move that
        // disagrees with the receiver's history.
        loop {
            let (records, last) = spool.chunk()?;
            if checked.is_ok() {
                checked = self.read_import(id, item.session_ref, |conn, history| {
                    overlap.check_chunk(conn, history, item, before.floor.as_ref(), &records)
                });
            }
            if last {
                break;
            }
        }
        checked?;
        if !overlap.found_floor || overlap.matches != before.count {
            return Err(overlap_conflict().into());
        }
        Ok(overlap)
    }

    /// Authenticate a private, immutable ciphertext spool while checking local
    /// overlap. Reopen it for bounded writes only after both checks succeed.
    pub fn import_hub_takeover_stream<R: Read>(
        &self,
        id: [u8; 16],
        item: &HubImportItem<'_>,
        name: &str,
        max_record_bytes: usize,
        open_stream: impl FnMut() -> std::io::Result<R>,
    ) -> Result<bool, EngramStoreError> {
        self.import_hub_takeover_stream_with_progress(
            id,
            item,
            Some(name),
            max_record_bytes,
            open_stream,
            || {},
        )
    }

    /// Like `import_hub_takeover_stream`, with a notification after a chunk
    /// durably adds records or publishes the stream. Replayed chunks with no
    /// new rows do not count as progress. A hub download passes its file's
    /// name, `<sender>.<receiver>.<id>`, and gets a receipt for it. A local
    /// source has no such file.
    pub fn import_hub_takeover_stream_with_progress<R: Read>(
        &self,
        id: [u8; 16],
        item: &HubImportItem<'_>,
        name: Option<&str>,
        max_record_bytes: usize,
        mut open_stream: impl FnMut() -> std::io::Result<R>,
        mut on_progress: impl FnMut(),
    ) -> Result<bool, EngramStoreError> {
        let mut open = || {
            SpoolRecords::new(
                item,
                open_stream().map_err(io_import_error)?,
                max_record_bytes,
            )
        };
        if self
            .inner
            .with_conn(|conn| ReceiverMode::for_cut(conn, id))?
            == ReceiverMode::Staged
        {
            return self.import_staged_stream(id, item, name, open, on_progress);
        }
        let Some(mut expected) = self.read_import(id, item.session_ref, |conn, history| {
            is_pending(conn, id, item)?
                .then(|| Fingerprint::read(conn, history, item))
                .transpose()
        })?
        else {
            return Ok(false);
        };
        let overlap = match self.authenticate_and_check_overlap(id, item, &expected, open()?) {
            Err(EngramStoreError::Conflict(conflict))
                if conflict.reason == "cut_import_conflict" =>
            {
                // A changed snapshot should cause a retry, not reject the move.
                return self.read_import(id, item.session_ref, |conn, history| {
                    if !is_pending(conn, id, item)? {
                        return Ok(false);
                    }
                    if Fingerprint::read(conn, history, item)? != expected {
                        return Err(history_changed());
                    }
                    Err(overlap_conflict())
                });
            }
            overlap => overlap?,
        };
        let mut spool = open()?;
        let mut first = true;
        loop {
            let (records, last) = spool.chunk()?;
            // The store keeps SQLITE_FULL typed through BEGIN, statements, and COMMIT.
            let committed = self.with_conn_fenced(|conn| {
                if !is_pending(conn, id, item)? {
                    return Ok(None);
                }
                let history = resolve_history(conn, HistoryScope::Cut(item.session_ref, id))?;
                if Fingerprint::read(conn, &history, item)? != expected {
                    return Err(history_changed());
                }
                if first {
                    let started: bool = conn.query_row(
                        "SELECT started FROM session_hub_takeover_streams WHERE cut_id=?1 AND object_index=?2",
                        params![id, sql_u64(item.index)?], |r| r.get(0),
                    )?;
                    let empty = !started && stream_empty_at_start(conn, &history, item, &expected)?;
                    overlap.apply_prefix(conn, &history, item, &expected)?;
                    // An import that goes on after an interruption keeps the end from
                    // its first start, because its own records are here by now.
                    let end = expected
                        .session_known()
                        .then(|| sql_u64(overlap.local_end))
                        .transpose()?;
                    conn.execute(
                        "UPDATE session_hub_takeover_streams
                         SET end_before=CASE WHEN started=0 THEN ?3 ELSE end_before END,
                             empty_at_start=CASE WHEN started=0 THEN ?4 ELSE empty_at_start END,started=1
                         WHERE cut_id=?1 AND object_index=?2",
                        params![id, sql_u64(item.index)?, end, empty],
                    )?;
                }
                let floor = overlap.local_floor.min(item.floor);
                let wrote = write_chunk(conn, &history, item, floor, &records)?;
                if last {
                    if overlap.reopen {
                        reopen_stream(conn, &history, item, expected.signed.as_ref())?;
                    }
                    publish_stream(conn, &history, id, item, name)?;
                } else {
                    expected = Fingerprint::read(conn, &history, item)?;
                }
                Ok(Some(wrote || last))
            })?;
            let Some(progressed) = committed else {
                return Ok(false);
            };
            if progressed {
                on_progress();
            }
            if last {
                self.session_changes.notify(Some(item.session_ref));
                return Ok(true);
            }
            first = false;
        }
    }
}
