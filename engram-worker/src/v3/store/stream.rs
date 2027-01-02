//! Bounded readers for the existing binary records and serialized sweep mark.

use super::*;
use engram_core::cloud::v3::{
    decide::{self, ContributorKind},
    idset,
};

#[cfg(test)]
thread_local! {
    static SCRATCH: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}
#[cfg(test)]
pub(super) fn scratch() -> (usize, usize) {
    SCRATCH.with(|s| s.replace((0, 0)))
}
fn note_scratch(window: usize, record: usize) {
    #[cfg(test)]
    SCRATCH.with(|s| {
        let old = s.get();
        s.set((old.0.max(window), old.1.max(record)));
    });
    #[cfg(not(test))]
    let _ = (window, record);
}

/// A descriptor still authenticates the entire record. No caller may act on
/// emitted members until `finish` has checked the length and digest.
struct Reader<'a, B: SqlBackend> {
    sets: SetStore<'a, B>,
    owner: Option<OwnerKey>,
    chunks: u32,
    len: u64,
    expected: [u8; 32],
    digest: blake3::Hasher,
    bytes: Vec<u8>,
    offset: usize,
    next: u32,
    position: u64,
}

impl<'a, B: SqlBackend> Reader<'a, B> {
    fn new(rows: &'a SqlRows<B>, payload: &[u8]) -> Result<Self> {
        let mut input = super::super::retention::record_payload(payload)?;
        let tag = u8::read(&mut input)?;
        let mut out = Self {
            sets: SetStore::prepared(rows),
            owner: None,
            chunks: 0,
            len: 0,
            expected: [0; 32],
            digest: blake3::Hasher::new(),
            bytes: vec![],
            offset: 0,
            next: 0,
            position: 0,
        };
        match tag {
            0 if input.len() <= BLOB_CHUNK => {
                out.bytes = input.to_vec();
                out.len = input.len() as u64;
                note_scratch(0, out.bytes.capacity());
            }
            1 => {
                out.owner = Some(OwnerKey {
                    kind: u8::read(&mut input)?,
                    id: Id::read(&mut input)?,
                    version: u32::read(&mut input)?,
                });
                out.chunks = u32::read(&mut input)?;
                out.len = u64::read(&mut input)?;
                out.expected = <[u8; 32]>::read(&mut input)?;
                if !input.is_empty()
                    || out.len == 0
                    || out.chunks == 0
                    || out.len.div_ceil(BLOB_CHUNK as u64) != u64::from(out.chunks)
                {
                    return Err(Refusal::SetCorrupt);
                }
            }
            _ => return Err(Refusal::SetCorrupt),
        }
        Ok(out)
    }

    fn fill(&mut self) -> Result<()> {
        if self.offset < self.bytes.len() {
            return Ok(());
        }
        let owner = self.owner.ok_or(Refusal::SetCorrupt)?;
        if self.next >= self.chunks {
            return Err(Refusal::SetCorrupt);
        }
        self.bytes = self
            .sets
            .get_chunk(owner, self.next)?
            .ok_or(Refusal::SetCorrupt)?;
        note_scratch(0, self.bytes.capacity());
        let expected = (self.len - u64::from(self.next) * BLOB_CHUNK as u64).min(BLOB_CHUNK as u64);
        if self.bytes.len() as u64 != expected {
            return Err(Refusal::SetCorrupt);
        }
        self.next += 1;
        self.offset = 0;
        Ok(())
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        let mut written = 0;
        while written < N {
            self.fill()?;
            let n = (N - written).min(self.bytes.len() - self.offset);
            let part = &self.bytes[self.offset..self.offset + n];
            out[written..written + n].copy_from_slice(part);
            self.digest.update(part);
            self.offset += n;
            self.position += n as u64;
            written += n;
        }
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.bytes::<1>()?[0])
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes()?))
    }
    fn count(&mut self, minimum_width: u64) -> Result<u64> {
        let n = self.number()?;
        if n > self.len.saturating_sub(self.position) / minimum_width {
            return Err(Refusal::SetCorrupt);
        }
        Ok(n)
    }
    fn version(&mut self) -> Result<()> {
        if self.byte()? == 1 {
            Ok(())
        } else {
            Err(Refusal::SetCorrupt)
        }
    }
    fn ids(&mut self, mut emit: impl FnMut(Id) -> Result<()>) -> Result<()> {
        let n = self.count(16)?;
        let mut previous = None;
        for _ in 0..n {
            let id = self.bytes()?;
            if previous.is_some_and(|last| last >= id) {
                return Err(Refusal::SetCorrupt);
            }
            previous = Some(id);
            emit(id)?;
        }
        Ok(())
    }
    fn finish(self) -> Result<()> {
        if self.position != self.len
            || self
                .owner
                .is_some_and(|_| self.digest.finalize().as_bytes() != &self.expected)
        {
            return Err(Refusal::SetCorrupt);
        }
        Ok(())
    }
    fn seek(&mut self, position: u64) -> Result<()> {
        if position > self.len {
            return Err(Refusal::SetCorrupt);
        }
        if self.owner.is_some() {
            self.bytes.clear();
            self.offset = 0;
            self.next = u32::try_from(position / BLOB_CHUNK as u64).map_err(storage_error)?;
            self.fill()?;
            self.offset = (position % BLOB_CHUNK as u64) as usize;
        } else {
            self.offset = position as usize;
        }
        self.position = position;
        Ok(())
    }
    fn batch_key(&mut self) -> Result<BatchKey> {
        let domain = match self.byte()? {
            0 => Domain::Publish,
            1 => Domain::Session,
            2 => Domain::Journal,
            _ => return Err(Refusal::SetCorrupt),
        };
        let owner = self.bytes()?;
        let seq_key = match self.byte()? {
            0 => SeqKey::BatchSeq(self.number()?),
            1 => SeqKey::ClientKey(self.bytes()?),
            _ => return Err(Refusal::SetCorrupt),
        };
        Ok(BatchKey {
            domain,
            owner,
            seq_key,
        })
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    /// Pages contain at most four records. Inline bodies are capped at
    /// `BLOB_CHUNK`, and wrappers carry only bounded per-generation metadata.
    /// A short page avoids a redundant terminal lookup.
    pub(super) fn visit_records(
        &self,
        table: &str,
        keys: &[(&str, KeyColumn)],
        predicate: &str,
        params: &[SqlParam],
        visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.visit_record_pages(table, keys, predicate, params, 4, visit)
    }

    fn visit_record_pages(
        &self,
        table: &str,
        keys: &[(&str, KeyColumn)],
        predicate: &str,
        params: &[SqlParam],
        limit: usize,
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let columns = keys
            .iter()
            .map(|(name, kind)| format!("{name} AS {}", kind.alias()))
            .collect::<Vec<_>>()
            .join(",");
        let order = keys
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(",");
        let mut cursor: Option<Vec<SqlParam>> = None;
        loop {
            let mut bindings = params.to_vec();
            let after = if let Some(cursor) = &cursor {
                bindings.extend(cursor.clone());
                format!(" AND ({order}) > ({})", vec!["?"; keys.len()].join(","))
            } else {
                String::new()
            };
            let page = self.query::<PageRow>(&format!("SELECT payload,{columns} FROM {table} WHERE {predicate}{after} ORDER BY {order} LIMIT {limit}"), &bindings)?;
            for row in &page {
                visit(&row.payload)?;
            }
            if page.len() < limit {
                return Ok(());
            }
            let row = page.last().ok_or(Refusal::SetCorrupt)?;
            cursor = Some(
                keys.iter()
                    .map(|(_, kind)| kind.param(row))
                    .collect::<Result<_>>()?,
            );
        }
    }

    pub(crate) fn visit_orphan_descriptors(
        &self,
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        use KeyColumn::{BlobA, BlobB, Number};
        // Use the physical primary keys, not computed text keys that make
        // SQLite scan and sort the descriptor table for every page.
        type Source = (&'static str, &'static [(&'static str, KeyColumn)]);
        let sources: &[Source] = &[
            ("v3_generations", &[("device", BlobA), ("rank", Number)]),
            ("v3_reservations", &[("pub_id", BlobA)]),
            (
                "(SELECT domain,owner,seq_key,claims AS payload FROM v3_claim_batches)",
                &[("domain", Number), ("owner", BlobA), ("seq_key", BlobB)],
            ),
            ("v3_open_batches", &[("id", Number)]),
            ("v3_sweep", &[("id", Number)]),
            (
                "(SELECT epoch,seq,members AS payload FROM v3_deletion_batches)",
                &[("epoch", BlobA), ("seq", Number)],
            ),
            ("v3_pin_events", &[("event_seq", Number)]),
            ("v3_device_leases", &[("device", BlobA)]),
            ("v3_containers", &[("session_ref", BlobA)]),
            ("v3_index_sets", &[("index_id", BlobA)]),
            (
                "(SELECT pin_id,scope AS payload FROM v2_pins)",
                &[("pin_id", BlobA)],
            ),
        ];
        for (table, keys) in sources {
            self.visit_record_pages(table, keys, "length(payload)>0", &[], 256, &mut visit)?;
        }
        Ok(())
    }

    pub(crate) fn visit_container_set_owners(&self, mut visit: impl FnMut(OwnerKey)) -> Result<()> {
        // A container stored under another row key still owns its immutable
        // set through the session and version in its payload, just as in mark.
        self.visit_record_pages(
            "v3_containers",
            &[("session_ref", KeyColumn::BlobA)],
            "1",
            &[],
            256,
            |payload| {
                let c = self.decode_record::<ContainerRecord>(payload)?.metadata;
                visit(OwnerKey::container(c.session_ref, c.set_version));
                Ok(())
            },
        )
    }

    fn visit_generation(
        &self,
        payload: &[u8],
        ownership: bool,
        now: u64,
        emit: &mut dyn FnMut(ContributorKind, Id) -> Result<()>,
    ) -> Result<()> {
        use ContributorKind::*;
        let mut r = Reader::new(self.rows, payload)?;
        r.version()?;
        let key = GenerationKey {
            device: r.bytes()?,
            rank: r.number()?,
        };
        match r.byte()? {
            0 | 2 | 3 => {}
            1 => {
                r.number()?;
            }
            _ => return Err(Refusal::SetCorrupt),
        }
        let manifest = r.bytes()?;
        let metadata = super::super::retention::overlay_generation(
            self.rows,
            Generation {
                key,
                state: GenerationState::Retained,
                manifest,
                full: vec![],
                generation_section: vec![],
                sections: Default::default(),
                floors: Default::default(),
            },
        )?;
        // Same rule as `decide::live_contributors`: a closure that a restore
        // pin may still be admitted on is protected whole.
        let full = decide::closure_live(metadata.state, now);
        let floor =
            !full && metadata.state != GenerationState::Removing && !metadata.floors.is_empty();
        if ownership {
            emit(C1, manifest)?;
        }
        r.ids(|id| {
            if ownership || full {
                emit(C1, id)?;
            }
            Ok(())
        })?;
        r.ids(|id| {
            if floor && !ownership {
                emit(C2, id)?;
            }
            Ok(())
        })?;
        let sections = r.count(24)?;
        if sections > 4096 {
            return Err(Refusal::SetCorrupt);
        }
        let mut present = BTreeSet::new();
        for _ in 0..sections {
            let entry = r.bytes()?;
            if !present.insert(entry) {
                return Err(Refusal::SetCorrupt);
            }
            r.ids(|id| {
                if floor && metadata.floors.contains(&entry) && !ownership {
                    emit(C2, id)?;
                }
                Ok(())
            })?;
        }
        if floor && !metadata.floors.is_subset(&present) {
            return Err(Refusal::SetCorrupt);
        }
        r.ids(|_| Ok(()))?;
        r.finish()
    }

    fn visit_batch(
        &self,
        payload: &[u8],
        active: bool,
        watermark: u64,
        ownership: bool,
        emit: &mut dyn FnMut(ContributorKind, Id) -> Result<()>,
    ) -> Result<()> {
        use ContributorKind::*;
        let mut r = Reader::new(self.rows, payload)?;
        r.version()?;
        let key = r.batch_key()?;
        r.bytes::<16>()?;
        let device = r.bytes::<16>()?;
        r.number()?;
        let count = r.count(57)?;
        let journal = match (key.domain, key.seq_key) {
            (Domain::Publish, SeqKey::BatchSeq(_)) | (Domain::Session, SeqKey::ClientKey(_)) => {
                false
            }
            (Domain::Journal, SeqKey::ClientKey(_)) if key.owner == device && count == 1 => true,
            _ => return Err(Refusal::SetCorrupt),
        };
        let mut states = Reader::new(self.rows, payload)?;
        states.seek(
            r.position
                .checked_add(count.checked_mul(57).ok_or(Refusal::SetCorrupt)?)
                .ok_or(Refusal::SetCorrupt)?,
        )?;
        if states.count(1)? != count {
            return Err(Refusal::SetCorrupt);
        }
        let mut tail = Reader::new(self.rows, payload)?;
        tail.seek(
            states
                .position
                .checked_add(count)
                .ok_or(Refusal::SetCorrupt)?,
        )?;
        if tail.byte()? > 3 {
            return Err(Refusal::SetCorrupt);
        }
        let named_seq = tail.number()?;
        if tail.position != tail.len {
            return Err(Refusal::SetCorrupt);
        }
        let mut previous = None;
        for _ in 0..count {
            let id = r.bytes()?;
            let object_type = r.byte()?;
            let wire_len = r.number()?;
            let wire_b3 = r.bytes::<32>()?;
            if journal
                && !decide::tails::valid_claims(&[engram_core::client_ops::PublishClaim {
                    object_id: id,
                    object_type,
                    wire_len,
                    wire_b3,
                }])
            {
                return Err(Refusal::SetCorrupt);
            }
            let fate = states.byte()?;
            if fate > 3 {
                return Err(Refusal::SetCorrupt);
            }
            // Admission writes claims in sorted id order, so selected claims
            // must be strictly increasing.
            let selected = ownership
                || (active && fate == 0)
                || (!active && named_seq > watermark && fate == 1);
            if selected {
                if previous.is_some_and(|last| last >= id) {
                    return Err(Refusal::SetCorrupt);
                }
                previous = Some(id);
                emit(if active { C4 } else { E1 }, id)?;
            }
        }
        if r.count(1)? != count {
            return Err(Refusal::SetCorrupt);
        }
        for _ in 0..count {
            if r.byte()? > 3 {
                return Err(Refusal::SetCorrupt);
            }
        }
        if r.byte()? > 3 {
            return Err(Refusal::SetCorrupt);
        }
        r.number()?;
        r.finish()
    }

    fn visit_open(&self, emit: &mut dyn FnMut(ContributorKind, Id) -> Result<()>) -> Result<()> {
        let Some(row) = self
            .query::<PayloadRow>("SELECT payload FROM v3_open_batches WHERE id=1", &[])?
            .pop()
        else {
            return Ok(());
        };
        let mut directory = Reader::new(self.rows, &row.payload)?;
        directory.version()?;
        let count = directory.count(26)?;
        let mut previous = None;
        for _ in 0..count {
            let key = directory.batch_key()?;
            if previous.is_some_and(|last| last >= key) {
                return Err(Refusal::SetCorrupt);
            }
            previous = Some(key);
            let batch = self.query::<PayloadRow>("SELECT claims AS payload FROM v3_claim_batches WHERE domain=? AND owner=? AND seq_key=?", &batch_params(key))?.pop().ok_or(Refusal::SetCorrupt)?;
            self.visit_batch(&batch.payload, true, 0, false, emit)?;
        }
        directory.finish()
    }

    fn visit_set(
        &self,
        owner: OwnerKey,
        chunks: u32,
        digest: Id,
        mut emit: impl FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        let mut failure = None;
        idset::visit(
            owner,
            0,
            chunks,
            digest,
            |chunk| {
                SetStore::prepared(self.rows)
                    .get_chunk(owner, chunk)
                    .ok()
                    .flatten()
            },
            |id| {
                if failure.is_none() {
                    if let Err(error) = emit(id) {
                        failure = Some(error);
                    }
                }
            },
        )
        .map_err(storage_error)?;
        failure.map_or(Ok(()), Err)
    }

    fn index_record(&self, id: Id) -> Result<Option<IndexRecord>> {
        self.one(
            "SELECT payload FROM v3_index_sets WHERE index_id=?",
            &[blob(id)],
        )
    }

    fn walk_index(
        &self,
        id: Id,
        record: IndexRecord,
        session: Id,
        leaf: bool,
        emit: &mut dyn FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        let metadata = &record.metadata;
        if !metadata.finalized
            || metadata.session_ref != session
            || (leaf && metadata.kind != IndexKind::Leaf)
        {
            return Err(Refusal::SetCorrupt);
        }
        self.visit_set(OwnerKey::index(id), record.chunks, record.digest, |child| {
            emit(child)?;
            let index = self.index_record(child)?;
            match metadata.kind {
                IndexKind::Leaf if index.is_some() => Err(Refusal::SetCorrupt),
                IndexKind::Leaf => Ok(()),
                IndexKind::Super => self.walk_index(
                    child,
                    index.ok_or(Refusal::SetCorrupt)?,
                    session,
                    true,
                    emit,
                ),
            }
        })
    }

    fn walk_closure(
        &self,
        record: &ContainerRecord,
        emit: &mut dyn FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        let c = &record.metadata;
        if let Some(token) = c.head.token_object_id {
            emit(token.0)?;
        }
        self.visit_set(
            OwnerKey::container(c.session_ref, c.set_version),
            record.chunks,
            record.digest,
            |id| {
                if c.head.token_object_id.is_none() {
                    return Err(Refusal::SetCorrupt);
                }
                emit(id)?;
                if let Some(index) = self.index_record(id)? {
                    self.walk_index(id, index, c.session_ref, false, emit)?;
                }
                Ok(())
            },
        )?;
        if c.head.token_object_id.is_none() && c.head != decide::empty_head() {
            return Err(Refusal::SetCorrupt);
        }
        Ok(())
    }

    fn visit_container(
        &self,
        payload: &[u8],
        emit: &mut dyn FnMut(ContributorKind, Id) -> Result<()>,
    ) -> Result<()> {
        let record = self.decode_record::<ContainerRecord>(payload)?;
        let mut digest = blake3::Hasher::new();
        digest.update(b"engram/v3/idset");
        decide::sorted_windows(
            |emit| self.walk_closure(&record, emit),
            |window| {
                let mut direct = BTreeSet::new();
                let c = &record.metadata;
                self.visit_set(
                    OwnerKey::container(c.session_ref, c.set_version),
                    record.chunks,
                    record.digest,
                    |id| {
                        if window.binary_search(&id).is_ok() {
                            direct.insert(id);
                        }
                        Ok(())
                    },
                )?;
                if let Some(token) = c.head.token_object_id {
                    direct.insert(token.0);
                }
                for id in window {
                    digest.update(id);
                    emit(
                        if direct.contains(id) {
                            ContributorKind::C5
                        } else {
                            ContributorKind::C6
                        },
                        *id,
                    )?;
                }
                Ok(())
            },
        )?;
        if digest.finalize().as_bytes()[..16] != record.metadata.closure_digest {
            return Err(Refusal::ClosureDigestMismatch);
        }
        Ok(())
    }

    pub(super) fn stream_live(
        &self,
        now: u64,
        emit: &mut dyn FnMut(ContributorKind, Id) -> Result<()>,
    ) -> Result<()> {
        self.visit_records(
            "v3_generations",
            &[("device", KeyColumn::BlobA), ("rank", KeyColumn::Number)],
            "1",
            &[],
            |payload| self.visit_generation(payload, false, now, emit),
        )?;
        self.visit_pin_payloads(|row| {
            let mut r = Reader::new(self.rows, &row.scope)?;
            r.version()?;
            r.bytes::<16>()?;
            r.bytes::<16>()?;
            r.number()?;
            // Skip the original deadline stored in the scope. A renewal
            // advances only the SQL deadline, which governs protection.
            r.number()?;
            r.ids(|id| {
                if row.expires_at > now {
                    emit(ContributorKind::C3, id)?;
                }
                Ok(())
            })?;
            r.finish()
        })?;
        self.visit_open(emit)?;
        self.visit_records(
            "v3_containers",
            &[("session_ref", KeyColumn::BlobA)],
            "1",
            &[],
            |payload| self.visit_container(payload, emit),
        )?;
        self.visit_tails(&mut |id| emit(ContributorKind::C8, id))?;
        let watermark = self.registers()?.watermark;
        self.visit_records(
            "(SELECT domain,owner,seq_key,claims AS payload FROM v3_claim_batches)",
            &[
                ("domain", KeyColumn::Number),
                ("owner", KeyColumn::BlobA),
                ("seq_key", KeyColumn::BlobB),
            ],
            "1",
            &[],
            |payload| self.visit_batch(payload, false, watermark, false, emit),
        )?;
        self.visit_records(
            "v3_pin_events",
            &[("event_seq", KeyColumn::Number)],
            "1",
            &[],
            |payload| {
                let mut r = Reader::new(self.rows, payload)?;
                r.version()?;
                let seq = r.number()?;
                r.ids(|id| {
                    if seq > watermark {
                        emit(ContributorKind::E2, id)?;
                    }
                    Ok(())
                })?;
                r.finish()
            },
        )
    }

    pub(crate) fn owned_objects(
        &self,
        ids: &[Id],
        claims: bool,
        generations: bool,
    ) -> Result<BTreeSet<Id>> {
        let wanted: BTreeSet<_> = ids.iter().copied().collect();
        let mut owned = BTreeSet::new();
        let mut emit = |_: ContributorKind, id| {
            if wanted.contains(&id) {
                owned.insert(id);
            }
            Ok(())
        };
        if claims {
            self.visit_records(
                "(SELECT domain,owner,seq_key,claims AS payload FROM v3_claim_batches)",
                &[
                    ("domain", KeyColumn::Number),
                    ("owner", KeyColumn::BlobA),
                    ("seq_key", KeyColumn::BlobB),
                ],
                "1",
                &[],
                |payload| self.visit_batch(payload, false, 0, true, &mut emit),
            )?;
        }
        if generations {
            self.visit_records(
                "v3_generations",
                &[("device", KeyColumn::BlobA), ("rank", KeyColumn::Number)],
                "1",
                &[],
                // Ownership emits every generation id whatever its state, so
                // the clock plays no part.
                |payload| self.visit_generation(payload, true, 0, &mut emit),
            )?;
        }
        Ok(owned)
    }

    pub(crate) fn stream_mark(&self, now: u64) -> Result<(u64, u64)> {
        self.transaction(|| {
            let registers = self.registers()?;
            if registers.halted {
                return Err(Refusal::SetCorrupt);
            }
            let mut count = 0u64;
            let mut small = None;
            let mut union_window = Vec::with_capacity(2 * decide::MARK_WINDOW_IDS);
            let window_capacity = decide::sorted_windows_in(
                &mut union_window,
                |emit| self.stream_live(now, &mut |_, id| emit(id)),
                |window| {
                    small = if count == 0 {
                        Some(window.to_vec())
                    } else {
                        None
                    };
                    count = count
                        .checked_add(window.len() as u64)
                        .ok_or(Refusal::SetCorrupt)?;
                    Ok(())
                },
            )?;
            note_scratch(window_capacity * std::mem::size_of::<Id>(), 0);
            // Count first so the second pass writes precisely the old Mark
            // encoding, including its length prefix and whole-record digest.
            // Both passes share this transaction's immutable snapshot.
            self.apply(&[Effect::MarkReset])?;
            let mut bytes = Vec::with_capacity(BLOB_CHUNK);
            bytes.push(1);
            now.write(&mut bytes);
            registers.event_seq.write(&mut bytes);
            count.write(&mut bytes);
            let mut digest = blake3::Hasher::new();
            let mut chunk = 0u32;
            let mut len = 0u64;
            let mut flush = |bytes: &mut Vec<u8>| -> Result<()> {
                digest.update(bytes);
                len += bytes.len() as u64;
                self.apply(&[Effect::MarkChunk {
                    seq: registers.event_seq,
                    chunk,
                    bytes: std::mem::replace(bytes, Vec::with_capacity(BLOB_CHUNK)),
                }])?;
                chunk = chunk.checked_add(1).ok_or(Refusal::SetCorrupt)?;
                Ok(())
            };
            let mut write_window = |window: &[Id]| {
                for id in window {
                    let mut input = id.as_slice();
                    while !input.is_empty() {
                        let n = (BLOB_CHUNK - bytes.len()).min(input.len());
                        bytes.extend_from_slice(&input[..n]);
                        input = &input[n..];
                        if bytes.len() == BLOB_CHUNK {
                            flush(&mut bytes)?;
                        }
                    }
                }
                Ok(())
            };
            if let Some(window) = small {
                write_window(&window)?;
            } else {
                decide::sorted_windows_in(
                    &mut union_window,
                    |emit| self.stream_live(now, &mut |_, id| emit(id)),
                    &mut write_window,
                )?;
            }
            if !bytes.is_empty() {
                flush(&mut bytes)?;
            }
            self.apply(&[Effect::MarkStored {
                at: now,
                seq: registers.event_seq,
                chunks: chunk,
                len,
                digest: *digest.finalize().as_bytes(),
            }])?;
            Ok((count, registers.event_seq))
        })
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn mark_count(&self) -> Result<u64> {
        let Some(payload) = self
            .query::<PayloadRow>(
                "SELECT payload FROM v3_sweep WHERE id=1 AND payload IS NOT NULL",
                &[],
            )?
            .pop()
        else {
            return Ok(0);
        };
        let mut r = Reader::new(self.rows, &payload.payload)?;
        r.version()?;
        r.number()?;
        r.number()?;
        r.count(16)
    }

    pub(super) fn project_mark(&self, ids: &[Id]) -> Result<Option<Mark>> {
        let Some(payload) = self
            .query::<PayloadRow>(
                "SELECT payload FROM v3_sweep WHERE id=1 AND payload IS NOT NULL",
                &[],
            )?
            .pop()
        else {
            return Ok(None);
        };
        let mut r = Reader::new(self.rows, &payload.payload)?;
        r.version()?;
        let mut mark = Mark {
            at: r.number()?,
            seq: r.number()?,
            ids: Vec::with_capacity(ids.len()),
        };
        r.ids(|id| {
            if ids.binary_search(&id).is_ok() {
                mark.ids.push(id);
            }
            Ok(())
        })?;
        #[cfg(feature = "test-hooks")]
        self.rows
            .counting()
            .counters()
            .phases
            .mark_verified_bytes
            .fetch_add(r.len, std::sync::atomic::Ordering::Relaxed);
        r.finish()?;
        Ok(Some(mark))
    }
}
