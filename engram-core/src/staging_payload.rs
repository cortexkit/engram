//! Seal staged filetree payloads and shared slab objects.

use super::*;

struct PreparedPayload {
    reference: crate::commit::ObjRef,
    wire: Vec<u8>,
}

fn disk_full() -> StageError {
    StageError::FilledDiskFull {
        also_over_object_limit: false,
    }
}

fn slab_encoding() -> Encoding {
    #[cfg(feature = "capture-db")]
    let encoding = crate::capture_db::slab_encoding();
    #[cfg(not(feature = "capture-db"))]
    let encoding = Encoding::Zstd;
    encoding
}

impl PackStream {
    /// Try the smallest members first when the whole pack won't fit.
    fn smallest_first(&mut self) {
        let previous = std::mem::take(&mut self.buffer);
        self.members
            .sort_unstable_by(|a, b| (a.len, &a.item_path).cmp(&(b.len, &b.item_path)));
        self.buffer.reserve(previous.len());
        for member in &mut self.members {
            let original = member.offset as usize;
            member.offset = self.buffer.len() as u64;
            self.buffer
                .extend_from_slice(&previous[original..original + member.len as usize]);
        }
    }
}

impl Staging<'_> {
    /// Seal payloads through one identity, ciphertext and local-write path.
    /// Callers supply a digest they already computed, avoiding a second full
    /// hash after the chunk dedup lookup.
    pub(super) fn seal_payload(
        &self,
        plaintext: &[u8],
        digest: [u8; 32],
        object_type: ObjectType,
        encoding: Encoding,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        disk_room: Option<&dyn Fn() -> u64>,
    ) -> Result<crate::commit::ObjRef, StageError> {
        if disk_room.is_some_and(|read| read() == 0) {
            return Err(disk_full());
        }
        let payload =
            self.prepare_payload(plaintext, digest, object_type, encoding, mint_object_id)?;
        self.write_payload(payload, disk_room)
    }

    fn prepare_payload(
        &self,
        plaintext: &[u8],
        digest: [u8; 32],
        object_type: ObjectType,
        encoding: Encoding,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<PreparedPayload, StageError> {
        let object_id = mint_object_id();
        let wire = seal(
            self.bmk,
            &ObjectContext {
                encoding,
                ..self.ctx(object_id, object_type)
            },
            &fresh_nonce(),
            plaintext,
        )?;
        Ok(PreparedPayload {
            reference: crate::commit::ObjRef {
                object_id,
                digest,
                encoding_id: encoding as u8,
                key_epoch: self.key_epoch,
                raw_len: plaintext.len() as u64,
                wire_len: wire.len() as u64,
                wire_b3: *blake3::hash(&wire).as_bytes(),
            },
            wire,
        })
    }

    fn write_payload(
        &self,
        payload: PreparedPayload,
        disk_room: Option<&dyn Fn() -> u64>,
    ) -> Result<crate::commit::ObjRef, StageError> {
        if disk_room.is_some_and(|read| payload.reference.wire_len > read()) {
            return Err(disk_full());
        }
        let object_id = payload.reference.object_id;
        let result = crate::private_fs::create_file(self.dir.join(hex(&object_id)))
            .and_then(|mut file| file.write_all(&payload.wire));
        if disk_room.is_some()
            && result
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::StorageFull)
        {
            self.discard_staged(&[object_id])?;
            return Err(disk_full());
        }
        result?;
        Ok(payload.reference)
    }

    /// Seal one slab: page-db pages or filetree pack members, concatenated.
    /// Both kinds share the object type, key derivation and digest rule, so a
    /// `DataRef::Slice` (which carries no object type) opens either.
    pub(crate) fn seal_slab(
        &self,
        plaintext: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<crate::commit::ObjRef, StageError> {
        self.seal_slab_in_room(plaintext, mint_object_id, None)
    }

    fn seal_slab_in_room(
        &self,
        plaintext: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        disk_room: Option<&dyn Fn() -> u64>,
    ) -> Result<crate::commit::ObjRef, StageError> {
        self.seal_payload(
            plaintext,
            *blake3::hash(plaintext).as_bytes(),
            ObjectType::Slab,
            slab_encoding(),
            mint_object_id,
            disk_room,
        )
    }

    /// Keep a prefix of the smallest members, without staging any of the trial
    /// packs. Using at most one pack also keeps the object budget unchanged.
    fn shrink_pack(
        &self,
        stream: &mut PackStream,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        disk_room: &dyn Fn() -> u64,
    ) -> Result<(usize, Option<crate::commit::ObjRef>), StageError> {
        let available = disk_room();
        let (mut kept, mut too_many) = (0, stream.members.len());
        if available == 0 || too_many == 1 {
            return Ok((0, None));
        }
        stream.smallest_first();
        let mut best = None;
        while too_many - kept > 1 {
            let middle = kept + (too_many - kept) / 2;
            let last = &stream.members[middle - 1];
            let prefix = &stream.buffer[..(last.offset + last.len) as usize];
            let trial = self.prepare_payload(
                prefix,
                *blake3::hash(prefix).as_bytes(),
                ObjectType::Slab,
                slab_encoding(),
                mint_object_id,
            )?;
            if trial.reference.wire_len <= available {
                kept = middle;
                best = Some(trial);
            } else {
                too_many = middle;
            }
        }
        match best.map(|payload| self.write_payload(payload, Some(disk_room))) {
            None | Some(Err(StageError::FilledDiskFull { .. })) => Ok((0, None)),
            Some(result) => Ok((kept, Some(result?))),
        }
    }

    /// Seal the members collected in `stream` as one pack and emit an item
    /// for each, naming its range of the pack.
    pub(super) fn seal_pack(
        &self,
        stream: &mut PackStream,
        items: &mut Vec<StagedItem>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        source: &mut FiletreeSource<'_>,
        status: &mut FiletreeStatus,
    ) -> Result<(), StageError> {
        let (kept, pack) = match source.disk_room {
            None => (
                stream.members.len(),
                Some(self.seal_slab(&stream.buffer, mint_object_id)?),
            ),
            Some(disk_room) => {
                match self.seal_slab_in_room(&stream.buffer, mint_object_id, Some(disk_room)) {
                    Ok(pack) => (stream.members.len(), Some(pack)),
                    Err(StageError::FilledDiskFull { .. }) => {
                        self.shrink_pack(stream, mint_object_id, disk_room)?
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        status.packs_written += usize::from(pack.is_some());
        for (index, member) in stream.members.drain(..).enumerate() {
            let Some(pack) = pack.as_ref().filter(|_| index < kept) else {
                source.without_disk_room.push(member.item_path);
                continue;
            };
            status.members_packed += 1;
            status.members_moved += usize::from(member.moved);
            items.push(StagedItem {
                path: member.item_path,
                mode: 0o644,
                raw_len: member.len,
                digest: member.digest,
                is_db: false,
                chunks: vec![ChunkRef {
                    object_type: ObjectType::Slab,
                    object_id: pack.object_id,
                    digest: pack.digest,
                    raw_len: pack.raw_len,
                    encoding_id: pack.encoding_id,
                    key_epoch: pack.key_epoch,
                    slice: Some(StagedSlice {
                        offset: member.offset,
                        len: member.len,
                    }),
                    wire_len: Some(pack.wire_len),
                    wire_b3: Some(pack.wire_b3),
                    staged_locally: true,
                }],
                closure_only: Vec::new(),
            });
        }
        stream.buffer.clear();
        Ok(())
    }

    /// Seal one complete chunk into staging (write only). Durability is
    /// NOT per-chunk: the ciphertext lands in the page cache here and is
    /// synced by `write_journal` before the journal commit point. That still
    /// opens and syncs each object serially; deferral separates sealing from
    /// the durability barrier, rather than reducing the number of fsyncs.
    ///
    /// The dedup key is the plaintext digest, so it is computed FIRST. A
    /// hit against `dedup` skips the compress/encrypt/write entirely and
    /// records the remembered remote object id; the publication plan is
    /// built from that same map, so it pins the same id and the skipped
    /// chunk is never sealed for nothing. A miss (or no map) seals and
    /// stages the chunk normally. The map is an optimization input only:
    /// `None` or an absent digest degrades to seal-everything and can never
    /// fail capture.
    pub(super) fn seal_chunk(
        &self,
        piece: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        local: &mut std::collections::HashMap<[u8; 32], ChunkRef>,
        disk_room: Option<&dyn Fn() -> u64>,
    ) -> Result<ChunkRef, StageError> {
        let digest = *blake3::hash(piece).as_bytes();
        if let Some(reference) = local.get(&digest) {
            return Ok(reference.clone());
        }
        if let Some(map) = dedup {
            if let Some(row) = map.lookup(&digest) {
                if row.slice.is_none() {
                    return Ok(ChunkRef {
                        object_type: ObjectType::Chunk,
                        object_id: row.object_id,
                        digest,
                        raw_len: piece.len() as u64,
                        encoding_id: row.encoding_id,
                        key_epoch: row.key_epoch,
                        slice: None,
                        wire_len: row.wire_len,
                        wire_b3: row.wire_b3,
                        staged_locally: false,
                    });
                }
            }
        }
        let object = self.seal_payload(
            piece,
            digest,
            ObjectType::Chunk,
            Encoding::Zstd,
            mint_object_id,
            disk_room,
        )?;
        let reference = ChunkRef {
            object_type: ObjectType::Chunk,
            object_id: object.object_id,
            digest,
            raw_len: piece.len() as u64,
            encoding_id: Encoding::Zstd as u8,
            key_epoch: self.key_epoch,
            slice: None,
            wire_len: Some(object.wire_len),
            wire_b3: Some(object.wire_b3),
            staged_locally: true,
        };
        local.insert(digest, reference.clone());
        Ok(reference)
    }
}
