//! Owner-addressed, independently validated chunks. Content digests are integrity
//! checks, never storage keys: equal sets belonging to different owners stay apart.
//! EIS1 uses u32 little-endian versions, chunk indices and counts; its digest is
//! the first 16 bytes of BLAKE3(domain bytes || concatenated 16-byte ids).

use super::{Digest, Id};

pub const IDSET_CHUNK_IDS: usize = 32_768;
pub const HEADER_LEN: usize = 92;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerKey {
    pub kind: u8,
    pub id: Id,
    pub version: u32,
}

impl OwnerKey {
    /// The generation identity is (device, rank), not the ids it references.
    pub fn generation(device: Id, rank: u64, version: u32) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"engram/v3/generation-owner");
        h.update(&device);
        h.update(&rank.to_le_bytes());
        Self {
            kind: 1,
            id: h.finalize().as_bytes()[..16].try_into().unwrap(),
            version,
        }
    }

    pub fn container(session_ref: Id, version: u32) -> Self {
        Self {
            kind: 2,
            id: session_ref,
            version,
        }
    }
    pub fn index(index_id: Id) -> Self {
        Self {
            kind: 3,
            id: index_id,
            version: 0,
        }
    }
    pub fn mark(epoch: Id) -> Self {
        Self {
            kind: 4,
            id: epoch,
            version: 0,
        }
    }
    pub fn candidates(epoch: Id) -> Self {
        Self {
            kind: 5,
            id: epoch,
            version: 0,
        }
    }

    pub fn encode(self) -> [u8; 24] {
        let mut out = [0; 24];
        out[0] = self.kind;
        out[4..20].copy_from_slice(&self.id);
        out[20..24].copy_from_slice(&self.version.to_le_bytes());
        out
    }
}

/// Identifies the offending owner and chunk even when no chunk bytes exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("set_corrupt")]
pub struct SetCorrupt {
    pub owner: OwnerKey,
    pub chunk: u32,
}

pub fn content_digest(ids: &[Id]) -> Digest {
    let mut h = blake3::Hasher::new();
    h.update(b"engram/v3/idset");
    for id in ids {
        h.update(id);
    }
    h.finalize().as_bytes()[..16].try_into().unwrap()
}

pub(crate) fn sorted(ids: &[Id]) -> bool {
    ids.windows(2).all(|w| w[0] < w[1])
}

/// The empty set has one explicit, zero-count chunk with zero bounds. Absence
/// cannot represent emptiness, because a missing row must fail closed.
pub fn encode(owner: OwnerKey, kind: u8, ids: &[Id]) -> Result<Vec<Vec<u8>>, SetCorrupt> {
    let bad = SetCorrupt { owner, chunk: 0 };
    if !sorted(ids) {
        return Err(bad);
    }
    let chunks = ids.len().div_ceil(IDSET_CHUNK_IDS).max(1);
    let chunk_count = u32::try_from(chunks).map_err(|_| bad)?;
    let digest = content_digest(ids);
    let mut out = Vec::with_capacity(chunks);
    for index in 0..chunks {
        let start = index * IDSET_CHUNK_IDS;
        let part = &ids[start..ids.len().min(start + IDSET_CHUNK_IDS)];
        let mut b = Vec::with_capacity(HEADER_LEN + part.len() * 16);
        b.extend_from_slice(b"EIS1");
        b.extend_from_slice(&[1, kind, 0, 0]);
        b.extend_from_slice(&owner.encode());
        b.extend_from_slice(&(index as u32).to_le_bytes());
        b.extend_from_slice(&chunk_count.to_le_bytes());
        b.extend_from_slice(&(part.len() as u32).to_le_bytes());
        b.extend_from_slice(part.first().unwrap_or(&[0; 16]));
        b.extend_from_slice(part.last().unwrap_or(&[0; 16]));
        b.extend_from_slice(&digest);
        for id in part {
            b.extend_from_slice(id);
        }
        out.push(b);
    }
    Ok(out)
}

/// Reads every declared chunk, checking its address, local invariants and the
/// whole-set digest. Callers can log the returned owner/chunk and halt a sweep.
pub fn read(
    owner: OwnerKey,
    kind: u8,
    chunk_count: u32,
    expected_digest: Digest,
    mut get_chunk: impl FnMut(u32) -> Option<Vec<u8>>,
) -> Result<Vec<Id>, SetCorrupt> {
    let mut ids = Vec::new();
    visit(
        owner,
        kind,
        chunk_count,
        expected_digest,
        &mut get_chunk,
        |id| ids.push(id),
    )?;
    Ok(ids)
}

/// Validate the same address, ordering and whole-set digest as `read`, retaining
/// only the current storage chunk. Consumers must discard partial results if
/// validation fails after the last emitted id.
pub fn visit(
    owner: OwnerKey,
    kind: u8,
    chunk_count: u32,
    expected_digest: Digest,
    mut get_chunk: impl FnMut(u32) -> Option<Vec<u8>>,
    mut emit: impl FnMut(Id),
) -> Result<(), SetCorrupt> {
    let mut previous = None;
    let mut digest = blake3::Hasher::new();
    digest.update(b"engram/v3/idset");
    if chunk_count == 0 {
        return Err(SetCorrupt { owner, chunk: 0 });
    }
    for index in 0..chunk_count {
        let bad = SetCorrupt {
            owner,
            chunk: index,
        };
        let b = get_chunk(index).ok_or(bad)?;
        if b.len() < HEADER_LEN
            || &b[..4] != b"EIS1"
            || b[4] != 1
            || b[5] != kind
            || b[6..8] != [0, 0]
            || b[8..32] != owner.encode()
        {
            return Err(bad);
        }
        let u32_at = |i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let count = u32_at(40) as usize;
        if u32_at(32) != index
            || u32_at(36) != chunk_count
            || count > IDSET_CHUNK_IDS
            || b.len() != HEADER_LEN + count * 16
            || b[76..92] != expected_digest
            || (count == 0 && chunk_count != 1)
        {
            return Err(bad);
        }
        let part = b[HEADER_LEN..].as_chunks::<16>().0;
        if !sorted(part)
            || b[44..60] != *part.first().unwrap_or(&[0; 16])
            || b[60..76] != *part.last().unwrap_or(&[0; 16])
            || matches!((previous.as_ref(), part.first()), (Some(a), Some(b)) if a >= b)
        {
            return Err(bad);
        }
        for id in part {
            digest.update(id);
            emit(*id);
        }
        previous = part.last().copied().or(previous);
    }
    if digest.finalize().as_bytes()[..16] != expected_digest {
        return Err(SetCorrupt {
            owner,
            chunk: chunk_count - 1,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: OwnerKey = OwnerKey {
        kind: 2,
        id: [3; 16],
        version: 0x04030201,
    };

    fn load(chunks: &[Vec<u8>], ids: &[Id]) -> Result<Vec<Id>, SetCorrupt> {
        read(OWNER, 7, chunks.len() as u32, content_digest(ids), |i| {
            chunks.get(i as usize).cloned()
        })
    }

    #[test]
    fn idset_vector_and_owner_identity() {
        let ids = [[1; 16], [2; 16]];
        let b = encode(OWNER, 7, &ids).unwrap();
        assert_eq!(
            content_digest(&ids),
            blake3::hash(&[b"engram/v3/idset".as_slice(), &[1; 16], &[2; 16]].concat()).as_bytes()
                [..16]
        );
        assert_eq!(
            &b[0][..44],
            &[
                b"EIS1".as_slice(),
                &[1, 7, 0, 0, 2, 0, 0, 0],
                &[3; 16],
                &[1, 2, 3, 4, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]
            ]
            .concat()
        );
        assert_eq!(load(&b, &ids).unwrap(), ids);
        let other = OwnerKey {
            version: 2,
            ..OWNER
        };
        assert_ne!(OWNER.encode(), other.encode());
        assert_eq!(&b[0][76..92], &encode(other, 7, &ids).unwrap()[0][76..92]);
        assert_eq!(
            load(&encode(OWNER, 7, &[]).unwrap(), &[]).unwrap(),
            Vec::<Id>::new()
        );
    }

    #[test]
    fn idset_chunk_limit_roundtrip() {
        let ids: Vec<Id> = (0..=IDSET_CHUNK_IDS as u128)
            .map(u128::to_be_bytes)
            .collect();
        let b = encode(OWNER, 7, &ids).unwrap();
        assert_eq!(b.len(), 2);
        assert_eq!(load(&b, &ids).unwrap(), ids);
    }

    #[test]
    fn idset_rejects_order() {
        let ids = [[1; 16], [3; 16], [2; 16], [4; 16]];
        let mut b = encode(OWNER, 7, &[[1; 16], [2; 16], [3; 16], [4; 16]]).unwrap();
        b[0][108..124].fill(3);
        b[0][124..140].fill(2);
        b[0][76..92].copy_from_slice(&content_digest(&ids));
        assert!(load(&b, &ids).is_err());
    }

    #[test]
    fn idset_rejects_bounds() {
        let ids = [[1; 16], [2; 16]];
        for offset in [44, 60] {
            let mut b = encode(OWNER, 7, &ids).unwrap();
            b[0][offset] ^= 1;
            assert!(load(&b, &ids).is_err());
        }
    }

    #[test]
    fn idset_rejects_count() {
        let ids = [[1; 16], [2; 16]];
        let mut b = encode(OWNER, 7, &ids).unwrap();
        b[0][40] = 1;
        assert!(load(&b, &ids).is_err());
    }

    #[test]
    fn idset_rejects_chunk_count() {
        let ids = [[1; 16], [2; 16]];
        let mut b = encode(OWNER, 7, &ids).unwrap();
        b[0][36] = 2;
        assert!(load(&b, &ids).is_err());
    }

    #[test]
    fn idset_rejects_oversized_chunk() {
        let ids: Vec<Id> = (0..=IDSET_CHUNK_IDS as u128)
            .map(u128::to_be_bytes)
            .collect();
        let chunks = encode(OWNER, 7, &ids).unwrap();
        let mut one = chunks[0].clone();
        one[36..40].copy_from_slice(&1u32.to_le_bytes());
        one[40..44].copy_from_slice(&((IDSET_CHUNK_IDS + 1) as u32).to_le_bytes());
        one[60..76].copy_from_slice(ids.last().unwrap());
        one.extend_from_slice(&chunks[1][92..]);
        assert!(load(&[one], &ids).is_err());
    }

    #[test]
    fn idset_rejects_cross_chunk_order() {
        let ids = [[2; 16], [1; 16]];
        let digest = content_digest(&ids);
        let mut b = vec![
            encode(OWNER, 7, &ids[..1]).unwrap().remove(0),
            encode(OWNER, 7, &ids[1..]).unwrap().remove(0),
        ];
        for (i, chunk) in b.iter_mut().enumerate() {
            chunk[32..36].copy_from_slice(&(i as u32).to_le_bytes());
            chunk[36..40].copy_from_slice(&2u32.to_le_bytes());
            chunk[76..92].copy_from_slice(&digest);
        }
        assert!(load(&b, &ids).is_err());
    }

    #[test]
    fn idset_rejects_content_digest() {
        let ids = [[1; 16], [2; 16]];
        let mut b = encode(OWNER, 7, &ids).unwrap();
        let fake = [9; 16];
        b[0][76..92].copy_from_slice(&fake);
        assert!(read(OWNER, 7, 1, fake, |i| b.get(i as usize).cloned()).is_err());
    }

    #[test]
    fn idset_rejects_missing_chunk() {
        let err = read(OWNER, 7, 1, content_digest(&[]), |_| None).unwrap_err();
        assert_eq!(err.to_string(), "set_corrupt");
        assert_eq!(err.owner, OWNER);
        assert!(read(OWNER, 7, 0, content_digest(&[]), |_| None).is_err());
    }

    #[test]
    fn idset_rejects_each_chunk_violation() {
        let ids = [[1; 16], [2; 16]];
        // Each byte alters one independent field: magic, version, kind,
        // reserved, owner, index, chunk count, count, bounds, digest or order.
        for offset in [0, 4, 5, 6, 8, 32, 36, 40, 44, 60, 76, 92] {
            let mut b = encode(OWNER, 7, &ids).unwrap();
            b[0][offset] ^= 3;
            assert!(load(&b, &ids).is_err(), "offset {offset}");
        }
        let mut b = encode(OWNER, 7, &ids).unwrap();
        b[0].pop();
        assert!(load(&b, &ids).is_err());
        let mut b = encode(OWNER, 7, &ids).unwrap();
        b[0][40..44].copy_from_slice(&((IDSET_CHUNK_IDS + 1) as u32).to_le_bytes());
        assert!(load(&b, &ids).is_err());
        assert!(encode(OWNER, 7, &[[2; 16], [1; 16]]).is_err());
    }
}
