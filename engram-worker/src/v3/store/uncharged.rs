//! Uncharged pages keep their original payload encoding, but their row keys
//! need not be dense or follow object order. Indexed bounds let a write split
//! or drop a page without moving its neighbours.
use super::*;

pub(super) const CHUNK_CAP: usize = engram_core::cloud::v3::store::CLEANUP_WINDOW;

#[derive(Deserialize)]
struct Chunk {
    chunk: i64,
    #[serde(with = "serde_bytes")]
    first_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    min_deadline: u64,
}

type Entry = (Id, u64);
const PREDECESSOR_SQL: &str = "SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE first_id<=? ORDER BY first_id DESC LIMIT 1";

pub(super) struct Interval {
    entries: Vec<Entry>,
    next_first: Option<Id>,
}

impl Interval {
    fn membership(&self, id: Id) -> Option<bool> {
        // This interval is the chunk at or before the looked-up key. It covers
        // every key from its first entry until the next chunk starts, including
        // the gap after its last entry. An empty predecessor covers the keys
        // before the first chunk, or the whole key space when none exists.
        (self.entries.first().is_none_or(|(first, _)| id >= *first)
            && self.next_first.is_none_or(|next| id < next))
        .then(|| {
            self.entries
                .binary_search_by_key(&id, |(key, _)| *key)
                .is_ok()
        })
    }
}

fn expiry((_, at): &Entry) -> u64 {
    at.saturating_add(UNCHARGED_RETAIN_MS)
}

pub(super) fn decode_page(bytes: &[u8]) -> Result<Vec<Entry>> {
    let page = decode::<Vec<Entry>>(bytes)?;
    if page.len() > CHUNK_CAP || !page.windows(2).all(|pair| pair[0].0 < pair[1].0) {
        return Err(Refusal::SetCorrupt);
    }
    Ok(page)
}

impl Chunk {
    fn entries(&self) -> Result<Vec<Entry>> {
        let page = decode_page(&self.bytes)?;
        if !page
            .first()
            .is_some_and(|(id, _)| id.as_slice() == self.first_id)
        {
            return Err(Refusal::SetCorrupt);
        }
        Ok(page)
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    pub(crate) fn cache_scan_uncharged(&self, objects: &[Object]) -> Result<()> {
        let Some((first, last)) = objects.first().zip(objects.last()) else {
            return Ok(());
        };
        if !objects.windows(2).all(|pair| pair[0].id < pair[1].id) {
            return Err(Refusal::InvalidInput);
        }
        // A page that starts before the listing can still contain its first
        // key. Seek that predecessor as well as pages starting in the range.
        let chunks = self.query::<Chunk>(
            "SELECT * FROM (SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE first_id<=?1 ORDER BY first_id DESC LIMIT 1) UNION ALL SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE first_id>?1 AND first_id<=?2",
            &[blob(first.id), blob(last.id)],
        )?;
        let mut members: BTreeMap<_, _> = objects.iter().map(|o| (o.id, false)).collect();
        for chunk in chunks {
            let entries = chunk.entries()?;
            let first = entries.first().ok_or(Refusal::SetCorrupt)?.0;
            let last = entries.last().ok_or(Refusal::SetCorrupt)?.0;
            for (id, uncharged) in members.range_mut(first..=last) {
                *uncharged |= entries.binary_search_by_key(id, |entry| entry.0).is_ok();
            }
        }
        self.decision
            .borrow_mut()
            .as_mut()
            .ok_or(Refusal::SetCorrupt)?
            .scan_uncharged = members;
        Ok(())
    }

    pub(super) fn uncharged_member(&self, id: Id) -> Result<bool> {
        if let Some(member) = self
            .decision
            .borrow()
            .as_ref()
            .and_then(|s| s.scan_uncharged.get(&id).copied())
        {
            return Ok(member);
        }
        if let Some(member) = self
            .decision
            .borrow()
            .as_ref()
            .and_then(|s| s.uncharged_page.as_ref())
            .and_then(|page| page.membership(id))
        {
            return Ok(member);
        }
        let entries = self
            .query::<Chunk>(PREDECESSOR_SQL, &[blob(id)])?
            .pop()
            .map(|chunk| chunk.entries())
            .transpose()?
            .unwrap_or_default();
        let found = entries.binary_search_by_key(&id, |entry| entry.0).is_ok();
        if self.decision.borrow().is_some() {
            #[derive(Deserialize)]
            struct Bound {
                #[serde(with = "serde_bytes")]
                first_id: Vec<u8>,
            }
            let next_first = self
                .query::<Bound>(
                    "SELECT first_id FROM v3_uncharged WHERE first_id>? ORDER BY first_id LIMIT 1",
                    &[blob(id)],
                )?
                .pop()
                .map(|b| b.first_id.try_into().map_err(|_| Refusal::SetCorrupt))
                .transpose()?;
            if let Some(snapshot) = self.decision.borrow_mut().as_mut() {
                snapshot.uncharged_page = Some(Interval {
                    entries,
                    next_first,
                });
            }
        }
        Ok(found)
    }

    pub(super) fn apply_uncharged(&self, changes: BTreeMap<Id, Option<u64>>) -> Result<()> {
        if changes.values().all(Option::is_none) {
            return self.remove_uncharged(changes);
        }
        let mut changes = changes.into_iter().peekable();
        while let Some((id, _)) = changes.peek().copied() {
            // Before the first bound, extend the first page rather than making
            // one row for each insert at the low end of the set.
            let chunk = match self.query::<Chunk>(PREDECESSOR_SQL, &[blob(id)])?.pop() {
                found @ Some(_) => found,
                None => self
                    .query::<Chunk>(
                        "SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE first_id IS NOT NULL ORDER BY first_id LIMIT 1",
                        &[],
                    )?
                    .pop(),
            };
            let next = if let Some(chunk) = &chunk {
                #[derive(Deserialize)]
                struct Bound {
                    #[serde(with = "serde_bytes")]
                    first_id: Vec<u8>,
                }
                self.query::<Bound>(
                    "SELECT first_id FROM v3_uncharged WHERE first_id>? ORDER BY first_id LIMIT 1",
                    &[blob(chunk.first_id.clone())],
                )?
                .pop()
                .map(|row| row.first_id)
            } else {
                None
            };
            let before = chunk
                .as_ref()
                .map(Chunk::entries)
                .transpose()?
                .unwrap_or_default();
            let mut entries = before.iter().copied().collect::<BTreeMap<_, _>>();
            while let Some((id, _)) = changes.peek() {
                if next
                    .as_ref()
                    .is_some_and(|next| id.as_slice() >= next.as_slice())
                {
                    break;
                }
                let (id, at) = changes.next().ok_or(Refusal::SetCorrupt)?;
                if let Some(at) = at {
                    entries.insert(id, at);
                } else {
                    entries.remove(&id);
                }
            }
            let entries: Vec<_> = entries.into_iter().collect();
            if entries != before {
                self.write_uncharged(chunk.as_ref(), &entries)?;
            }
        }
        Ok(())
    }

    fn remove_uncharged(&self, mut changes: BTreeMap<Id, Option<u64>>) -> Result<()> {
        // Start at the highest removal. A missing predecessor proves that
        // none of the remaining IDs are present, without opening the first page.
        while let Some((&id, _)) = changes.last_key_value() {
            let Some(chunk) = self.query::<Chunk>(PREDECESSOR_SQL, &[blob(id)])?.pop() else {
                break;
            };
            let mut entries = chunk.entries()?;
            let first = entries.first().ok_or(Refusal::SetCorrupt)?.0;
            let removals = changes.split_off(&first);
            let before = entries.len();
            entries.retain(|(id, _)| !removals.contains_key(id));
            if entries.len() != before {
                self.write_uncharged(Some(&chunk), &entries)?;
            }
        }
        Ok(())
    }

    fn write_uncharged(&self, old: Option<&Chunk>, entries: &[Entry]) -> Result<()> {
        let mut min = None;
        if entries.is_empty() {
            if let Some(old) = old {
                self.exec(
                    "DELETE FROM v3_uncharged WHERE chunk=?",
                    &[old.chunk.into()],
                )?;
            }
        } else {
            let pages = entries.len().div_ceil(CHUNK_CAP);
            // Keep room on both sides of a split for later inserts.
            for (i, page) in entries.chunks(entries.len().div_ceil(pages)).enumerate() {
                let chunk = if let Some(old) = old.filter(|_| i == 0) {
                    old.chunk
                } else {
                    #[derive(Deserialize)]
                    struct Key {
                        chunk: i64,
                    }
                    self.query::<Key>(
                        "SELECT COALESCE(MAX(chunk),-1)+1 AS chunk FROM v3_uncharged",
                        &[],
                    )?
                    .pop()
                    .ok_or(Refusal::SetCorrupt)?
                    .chunk
                };
                let at = page.iter().map(expiry).min().ok_or(Refusal::SetCorrupt)?;
                self.exec("INSERT INTO v3_uncharged(chunk,first_id,bytes,min_deadline) VALUES(?,?,?,?)
                    ON CONFLICT(chunk) DO UPDATE SET first_id=excluded.first_id,bytes=excluded.bytes,min_deadline=excluded.min_deadline",
                    &[chunk.into(), blob(page[0].0), blob(encode(&page.to_vec())), number(at)?])?;
                min = Some(min.map_or(at, |current: u64| current.min(at)));
            }
        }
        if let Some(deadline) = old
            .map(|old| old.min_deadline)
            .filter(|old| min.is_none_or(|new| new > *old))
        {
            self.exec("UPDATE v2_registers SET uncharged_deadline=(SELECT MIN(min_deadline) FROM v3_uncharged) WHERE id=1 AND uncharged_deadline=?", &[number(deadline)?])?;
        } else if let Some(deadline) = min {
            self.exec("UPDATE v2_registers SET uncharged_deadline=?1 WHERE id=1 AND (uncharged_deadline IS NULL OR uncharged_deadline>?1)", &[number(deadline)?])?;
        }
        Ok(())
    }

    pub fn prune_uncharged(&self, now: u64) -> Result<()> {
        self.transaction(|| {
            // An overdue successor keeps the alarm due, without walking any
            // remaining chunks in this invocation.
            let Some(chunk) = self.query::<Chunk>("SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE min_deadline<=? ORDER BY min_deadline,chunk LIMIT 1", &[number(now)?])?.pop() else {
                return Ok(());
            };
            let mut entries = chunk.entries()?;
            entries.retain(|entry| expiry(entry) > now);
            self.write_uncharged(Some(&chunk), &entries)
        })
    }

    pub fn uncharged_deadline(&self) -> Result<Option<u64>> {
        #[derive(Deserialize)]
        struct Deadline {
            uncharged_deadline: Option<u64>,
        }
        Ok(self
            .query::<Deadline>(
                "SELECT uncharged_deadline FROM v2_registers WHERE id=1",
                &[],
            )?
            .pop()
            .and_then(|row| row.uncharged_deadline))
    }
}
