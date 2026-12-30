//! Sorted candidate streams and transaction-local chunk replacement.
use super::*;
use std::collections::VecDeque;

// Committed candidate epochs are exactly 0 (completed) and 1 (scan). Negative
// epochs, and negative abandoned chunk keys, exist only during an atomic apply.
const TEMP_EPOCH_BASE: i64 = -2;
pub(crate) const WINDOW: usize = CLEANUP_WINDOW;

#[derive(Clone, Copy)]
struct Source {
    table: &'static str,
    epoch: Option<i64>,
}
const ORDINARY: Source = Source {
    table: "v3_candidates",
    epoch: Some(0),
};
const ABANDONED: Source = Source {
    table: "v3_abandoned",
    epoch: None,
};
const SCAN: Source = Source {
    table: "v3_candidates",
    epoch: Some(1),
};

#[derive(Deserialize)]
struct Chunk {
    chunk: i64,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
}

fn decode_chunk(bytes: &[u8]) -> Result<Vec<Candidate>> {
    let values: Vec<Candidate> = decode(bytes)?;
    if values.len() > MEMBERS_PER_CHUNK
        || !values.windows(2).all(|w| w[0].object.id < w[1].object.id)
    {
        return Err(Refusal::SetCorrupt);
    }
    Ok(values)
}

struct Input<'s, 'a, B: SqlBackend> {
    store: &'s SqlStore<'a, B>,
    source: Source,
    chunks: VecDeque<Chunk>,
    values: std::vec::IntoIter<Candidate>,
    next: Option<Candidate>,
    after: i64,
    end: bool,
}
impl<'s, 'a, B: SqlBackend> Input<'s, 'a, B> {
    fn new(store: &'s SqlStore<'a, B>, source: Source) -> Self {
        Self {
            store,
            source,
            chunks: VecDeque::new(),
            values: vec![].into_iter(),
            next: None,
            after: -1,
            end: false,
        }
    }
    fn seek(&mut self, id: Id) -> Result<()> {
        self.peek()?;
        // A range within the first window uses exactly the ordinary sequential
        // reads. Larger ranges binary-search the existing packed chunk keys.
        let Some(last) = self.chunks.back() else {
            return Ok(());
        };
        let values: Vec<Candidate> = decode(&last.bytes)?;
        if self.end || values.last().is_none_or(|c| c.object.id > id) {
            return Ok(());
        }
        #[derive(Deserialize)]
        struct Last {
            last: Option<i64>,
        }
        let params = self
            .source
            .epoch
            .map(SqlParam::Integer)
            .into_iter()
            .collect::<Vec<_>>();
        let predicate = if self.source.epoch.is_some() {
            " AND epoch=?"
        } else {
            ""
        };
        let last = self
            .store
            .query::<Last>(
                &format!(
                    "SELECT MAX(chunk) AS last FROM {} WHERE chunk>=0{predicate}",
                    self.source.table
                ),
                &params,
            )?
            .pop()
            .and_then(|r| r.last)
            .ok_or(Refusal::SetCorrupt)?;
        let mut lo = self.after + 1;
        let mut hi = last;
        if lo > hi {
            self.chunks.clear();
            self.values = vec![].into_iter();
            self.next = None;
            self.end = true;
            return Ok(());
        }
        let read = |chunk| -> Result<Chunk> {
            let mut params = vec![SqlParam::Integer(chunk)];
            params.extend(self.source.epoch.map(SqlParam::Integer));
            self.store
                .query_cleanup_chunks(
                    &format!(
                        "SELECT chunk,bytes FROM {} WHERE chunk=?{predicate}",
                        self.source.table
                    ),
                    &params,
                )?
                .pop()
                .ok_or(Refusal::SetCorrupt)
        };
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let row = read(mid)?;
            let values: Vec<Candidate> = decode(&row.bytes)?;
            if values.last().is_none_or(|c| c.object.id <= id) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let row = read(lo)?;
        self.chunks = vec![row].into();
        self.values = vec![].into_iter();
        self.next = None;
        self.after = lo;
        self.end = lo == last;
        Ok(())
    }
    fn peek(&mut self) -> Result<Option<&Candidate>> {
        while self.next.is_none() {
            self.next = self.values.next();
            if self.next.is_some() {
                break;
            }
            if let Some(chunk) = self.chunks.pop_front() {
                let values = decode_chunk(&chunk.bytes)?;
                self.values = values.into_iter();
                continue;
            }
            if self.end {
                break;
            }
            let mut params = vec![SqlParam::Integer(self.after)];
            let predicate = if let Some(epoch) = self.source.epoch {
                params.push(SqlParam::Integer(epoch));
                " AND epoch=?"
            } else {
                ""
            };
            let page = self.store.query_cleanup_chunks(
                &format!(
                    "SELECT chunk,bytes FROM {} WHERE chunk>?{predicate} ORDER BY chunk LIMIT 5",
                    self.source.table
                ),
                &params,
            )?;
            self.end = page.len() < 5;
            if let Some(last) = page.last() {
                self.after = last.chunk;
            }
            self.chunks = page.into();
        }
        Ok(self.next.as_ref())
    }
    fn take(&mut self, id: Id) -> Result<Option<Candidate>> {
        if self.peek()?.is_some_and(|c| c.object.id == id) {
            Ok(self.next.take())
        } else {
            Ok(None)
        }
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    fn query_cleanup_chunks(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Chunk>> {
        let chunks = self.query::<Chunk>(sql, params)?;
        #[cfg(feature = "test-hooks")]
        self.rows
            .counting()
            .counters()
            .phases
            .count_cleanup_chunk(chunks.iter().map(|chunk| chunk.bytes.len()).sum());
        Ok(chunks)
    }

    fn append_scan(&self, effects: &[Effect]) -> Result<bool> {
        let page: Vec<_> = effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::ScanCandidate(candidate) => Some(candidate.clone()),
                _ => None,
            })
            .collect();
        let Some(first) = page.first() else {
            return Ok(false);
        };
        if !page.windows(2).all(|w| w[0].object.id < w[1].object.id) {
            return Ok(false);
        }
        let mut next = 0i64;
        let mut filled = 0;
        if let Some(tail) = self
            .query_cleanup_chunks(
                "SELECT chunk,bytes FROM v3_candidates WHERE epoch=1 ORDER BY chunk DESC LIMIT 1",
                &[],
            )?
            .pop()
        {
            let mut values = decode_chunk(&tail.bytes)?;
            // Replayed or overlapping changes still use the sorted merge, so a
            // repeated sighting replaces the same id instead of duplicating it.
            if values
                .last()
                .is_none_or(|last| last.object.id >= first.object.id)
            {
                return Ok(false);
            }
            next = tail.chunk.checked_add(1).ok_or(Refusal::SetCorrupt)?;
            filled = page.len().min(MEMBERS_PER_CHUNK - values.len());
            if filled != 0 {
                values.extend_from_slice(&page[..filled]);
                self.exec(
                    "UPDATE v3_candidates SET bytes=? WHERE epoch=1 AND chunk=?",
                    &[blob(encode(&values)), SqlParam::Integer(tail.chunk)],
                )?;
            }
        }
        for values in page[filled..].chunks(MEMBERS_PER_CHUNK) {
            self.exec(
                "INSERT INTO v3_candidates(epoch,chunk,bytes) VALUES(1,?,?)",
                &[SqlParam::Integer(next), blob(encode(&values.to_vec()))],
            )?;
            next = next.checked_add(1).ok_or(Refusal::SetCorrupt)?;
        }
        Ok(true)
    }
}

struct Output<'s, 'a, B: SqlBackend> {
    store: &'s SqlStore<'a, B>,
    source: Source,
    buffer: Vec<Candidate>,
    staged: bool,
    chunk: u64,
}
impl<'s, 'a, B: SqlBackend> Output<'s, 'a, B> {
    fn new(store: &'s SqlStore<'a, B>, source: Source) -> Self {
        Self {
            store,
            source,
            buffer: Vec::new(),
            staged: false,
            chunk: 0,
        }
    }
    fn push(&mut self, c: Candidate) -> Result<()> {
        if !self.staged && self.buffer.len() == WINDOW {
            self.buffer.reserve_exact(1);
        }
        self.buffer.push(c);
        if (!self.staged && self.buffer.len() > WINDOW)
            || (self.staged && self.buffer.len() == MEMBERS_PER_CHUNK)
        {
            self.staged = true;
            self.flush(false)?;
        }
        Ok(())
    }
    fn flush(&mut self, final_chunk: bool) -> Result<()> {
        let end = if final_chunk {
            self.buffer.len()
        } else {
            self.buffer.len() / MEMBERS_PER_CHUNK * MEMBERS_PER_CHUNK
        };
        for values in self.buffer[..end].chunks(MEMBERS_PER_CHUNK) {
            let bytes = encode(&values.to_vec());
            if let Some(epoch) = self.source.epoch {
                self.store.exec(
                    "INSERT INTO v3_candidates(epoch,chunk,bytes) VALUES(?,?,?)",
                    &[
                        SqlParam::Integer(TEMP_EPOCH_BASE + epoch),
                        number(self.chunk)?,
                        blob(bytes),
                    ],
                )?;
            } else {
                self.store.exec(
                    "INSERT INTO v3_abandoned(chunk,bytes) VALUES(?,?)",
                    &[
                        SqlParam::Integer(
                            -1 - i64::try_from(self.chunk).map_err(|_| Refusal::SetCorrupt)?,
                        ),
                        blob(bytes),
                    ],
                )?;
            }
            self.chunk += 1;
        }
        self.buffer.drain(..end);
        Ok(())
    }
    fn finish(mut self) -> Result<()> {
        if !self.staged {
            return self
                .store
                .write_chunks(self.source.table, self.source.epoch, &self.buffer);
        }
        self.flush(true)?;
        if let Some(epoch) = self.source.epoch {
            self.store.exec(
                "DELETE FROM v3_candidates WHERE epoch=?",
                &[SqlParam::Integer(epoch)],
            )?;
            self.store.exec(
                "UPDATE v3_candidates SET epoch=? WHERE epoch=?",
                &[
                    SqlParam::Integer(epoch),
                    SqlParam::Integer(TEMP_EPOCH_BASE + epoch),
                ],
            )
        } else {
            self.store
                .exec("DELETE FROM v3_abandoned WHERE chunk>=0", &[])?;
            self.store
                .exec("UPDATE v3_abandoned SET chunk=-1-chunk WHERE chunk<0", &[])
        }
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    #[cfg(feature = "test-hooks")]
    pub(crate) fn seed_cleanup(&self, count: u32, history: bool, first_seen: u64) -> Result<()> {
        for start in (0..count).step_by(MEMBERS_PER_CHUNK) {
            let values: Vec<_> = (start..count.min(start + MEMBERS_PER_CHUNK as u32))
                .map(|n| Candidate {
                    object: Object {
                        id: (u128::from(n)).to_be_bytes(),
                        wire_len: 1,
                        uploaded_at: 0,
                    },
                    first_seen,
                    uncharged: true,
                    abandoned: false,
                })
                .collect();
            if history {
                for members in values.chunks(1000) {
                    self.apply(&[Effect::Deletion(Deletion {
                        batch_id: members[0].object.id,
                        members: members.to_vec(),
                        state: DeleteState::Deleted,
                        decremented: true,
                        deleted_at: Some(1),
                    })])?;
                }
            } else {
                for epoch in [0, 1] {
                    self.exec(
                        "INSERT INTO v3_candidates(epoch,chunk,bytes) VALUES(?,?,?)",
                        &[
                            SqlParam::Integer(epoch),
                            number(u64::from(start) / MEMBERS_PER_CHUNK as u64)?,
                            blob(encode(&values)),
                        ],
                    )?;
                }
            }
        }
        self.apply(&[Effect::Mark(Mark {
            at: 0,
            seq: 0,
            ids: vec![],
        })])?;
        // Mark resets scan state; install an identical scan using SQL so the
        // fixture itself never retains the whole candidate collection.
        if !history {
            self.exec("INSERT INTO v3_candidates(epoch,chunk,bytes) SELECT 1,chunk,bytes FROM v3_candidates WHERE epoch=0", &[])?;
        }
        Ok(())
    }

    pub(super) fn candidate_projection(
        &self,
        scanning: bool,
        ids: &[Id],
    ) -> Result<Vec<Candidate>> {
        let mut out = vec![];
        for source in if scanning {
            vec![SCAN]
        } else {
            vec![ORDINARY, ABANDONED]
        } {
            let mut input = Input::new(self, source);
            while let Some(c) = input.peek()? {
                let id = c.object.id;
                if ids.binary_search(&id).is_ok() {
                    out.push(c.clone());
                }
                input.take(id)?;
            }
        }
        out.sort_by_key(|c| c.object.id);
        Ok(out)
    }

    pub(super) fn history_projection(&self, ids: &[Id]) -> Result<DeletionFacts> {
        let mut out = BTreeMap::new();
        self.visit_records(
            "(SELECT epoch,seq,members AS payload FROM v3_deletion_batches)",
            &[("epoch", KeyColumn::BlobA), ("seq", KeyColumn::Number)],
            "1",
            &[],
            |payload| {
                let d: Deletion = self.decode_record(payload)?;
                if d.members.len() > 1000 {
                    return Err(Refusal::SetCorrupt);
                }
                for c in &d.members {
                    if ids.binary_search(&c.object.id).is_ok() {
                        out.entry(c.object.id).or_insert(DeletionFact {
                            batch_id: d.batch_id,
                            state: d.state,
                            incarnation: d.incarnation(c),
                        });
                    }
                }
                Ok(())
            },
        )?;
        Ok(out)
    }

    pub(super) fn apply_candidates(&self, effects: &[Effect]) -> Result<()> {
        let completed = effects.iter().any(|e| {
            matches!(
                e,
                Effect::Candidate(_) | Effect::RemoveCandidate(_) | Effect::CompleteCandidates
            )
        });
        let scanning = effects.iter().any(|e| {
            matches!(
                e,
                Effect::ScanCandidate(_)
                    | Effect::CompleteCandidates
                    | Effect::Mark(_)
                    | Effect::MarkReset
            )
        });
        let load_scan = scanning
            && !effects
                .iter()
                .take_while(|e| !matches!(e, Effect::CompleteCandidates))
                .any(|e| matches!(e, Effect::Mark(_) | Effect::MarkReset));
        if !completed && !scanning {
            return Ok(());
        }
        // A listing advances in key order. Preserve the existing packed rows
        // (apart from filling the partial tail) instead of merging every page
        // from the beginning. Promotion still validates the whole scan.
        if load_scan && !completed && self.append_scan(effects)? {
            return Ok(());
        }
        // Index only the caller's effect batch, never the stored candidate sets.
        let mut changes: BTreeMap<Id, Vec<(usize, &Effect)>> = BTreeMap::new();
        let mut global = vec![];
        for (index, effect) in effects.iter().enumerate() {
            match effect {
                Effect::Candidate(c) | Effect::ScanCandidate(c) => changes
                    .entry(c.object.id)
                    .or_default()
                    .push((index, effect)),
                Effect::RemoveCandidate(id) => {
                    changes.entry(*id).or_default().push((index, effect))
                }
                Effect::CompleteCandidates | Effect::Mark(_) | Effect::MarkReset => {
                    global.push((index, effect))
                }
                _ => (),
            }
        }
        let mut changes = changes.into_iter().peekable();
        let mut ordinary = Input::new(self, ORDINARY);
        let mut abandoned = Input::new(self, ABANDONED);
        let mut scan = Input::new(self, SCAN);
        let mut out = Output::new(self, ORDINARY);
        let mut abandoned_out = Output::new(self, ABANDONED);
        let mut scan_out = Output::new(self, SCAN);
        loop {
            let mut id = changes.peek().map(|(id, _)| *id);
            for input in [&mut ordinary, &mut abandoned]
                .into_iter()
                .filter(|_| completed)
                .chain(std::iter::once(&mut scan).filter(|_| load_scan))
            {
                if let Some(c) = input.peek()? {
                    id = Some(id.map_or(c.object.id, |id| id.min(c.object.id)));
                }
            }
            let Some(id) = id else {
                break;
            };
            let mut candidate = if completed {
                let ordinary = ordinary.take(id)?;
                abandoned.take(id)?.or(ordinary)
            } else {
                None
            };
            let mut scanned = if load_scan { scan.take(id)? } else { None };
            let local = if changes.peek().is_some_and(|(key, _)| *key == id) {
                changes.next().unwrap().1
            } else {
                vec![]
            };
            let mut local = local.into_iter().peekable();
            let mut globals = global.iter().copied().peekable();
            while local.peek().is_some() || globals.peek().is_some() {
                let (_, effect) = if globals
                    .peek()
                    .is_some_and(|g| local.peek().is_none_or(|l| g.0 < l.0))
                {
                    globals.next().unwrap()
                } else {
                    local.next().unwrap()
                };
                match effect {
                    Effect::Candidate(c) => candidate = Some(c.clone()),
                    Effect::RemoveCandidate(_) => candidate = None,
                    Effect::ScanCandidate(c) => scanned = Some(c.clone()),
                    Effect::Mark(_) | Effect::MarkReset => scanned = None,
                    Effect::CompleteCandidates => {
                        candidate = scanned.take().or(candidate.filter(|c| c.abandoned))
                    }
                    _ => unreachable!(),
                }
            }
            if completed {
                if let Some(c) = candidate {
                    if c.abandoned {
                        abandoned_out.push(c)?;
                    } else {
                        out.push(c)?;
                    }
                }
            }
            if scanning {
                if let Some(c) = scanned {
                    scan_out.push(c)?;
                }
            }
        }
        if completed {
            out.finish()?;
            abandoned_out.finish()?;
        }
        if scanning {
            scan_out.finish()?;
        }
        Ok(())
    }

    pub(super) fn candidate_range(
        &self,
        scanning: bool,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<Candidate>> {
        if limit == 0 {
            return Ok(vec![]);
        }
        let mut a = Input::new(self, if scanning { SCAN } else { ORDINARY });
        let mut b = Input::new(self, ABANDONED);
        if let Some(id) = after {
            a.seek(id)?;
            if !scanning {
                b.seek(id)?;
            }
        }
        let mut out = Vec::new();
        loop {
            let left = a.peek()?.map(|c| c.object.id);
            let right = if scanning {
                None
            } else {
                b.peek()?.map(|c| c.object.id)
            };
            let Some(id) = left.into_iter().chain(right).min() else {
                break;
            };
            let c = if scanning {
                a.take(id)?
            } else {
                let ordinary = a.take(id)?;
                b.take(id)?.or(ordinary)
            }
            .ok_or(Refusal::SetCorrupt)?;
            if after.is_none_or(|after| id > after) {
                if out.len() == CLEANUP_WINDOW {
                    out.reserve_exact(1);
                }
                out.push(c);
            }
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }
}
