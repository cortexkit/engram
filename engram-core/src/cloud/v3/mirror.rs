//! Versioned generation mirrors. EGM1 is followed by version 1, generation-row
//! fields, a length-prefixed EGS1, and length-prefixed full IdSet chunks. The
//! chunks are checked against the decoded GenSet before reconstruction uses it.
//! Integer fields are little-endian: rank, times and object_count are u64;
//! set_version, byte lengths and chunk counts are u32. Flags/state are u8.

use super::{
    codec::{count, Invalid, Reader},
    genset::GenSet,
    idset::{self, OwnerKey},
    Id,
};

pub use super::codec::Invalid as MirrorInvalid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationMirror {
    pub device: Id,
    pub rank: u64,
    pub pub_id: Id,
    pub manifest_id: Id,
    pub commit_hash: [u8; 32],
    pub head_hash: [u8; 32],
    pub published_at: u64,
    /// 0 retained, 1 quarantined, 2 retired, 3 removing.
    pub state: u8,
    pub quarantined_at: Option<u64>,
    pub set_version: u32,
    pub object_count: u64,
    pub mirror_written: bool,
    pub set: GenSet,
}

impl GenerationMirror {
    fn validate(&self) -> Result<(), Invalid> {
        self.set.validate()?;
        if self.manifest_id != self.set.manifest
            || self.object_count != self.set.full.len() as u64
            || self.state > 3
        {
            return Err(Invalid);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Invalid> {
        self.validate()?;
        let mut b = b"EGM1".to_vec();
        b.push(1);
        b.extend_from_slice(&self.device);
        b.extend_from_slice(&self.rank.to_le_bytes());
        b.extend_from_slice(&self.pub_id);
        b.extend_from_slice(&self.manifest_id);
        b.extend_from_slice(&self.commit_hash);
        b.extend_from_slice(&self.head_hash);
        b.extend_from_slice(&self.published_at.to_le_bytes());
        b.push(self.state);
        b.push(u8::from(self.quarantined_at.is_some()));
        b.extend_from_slice(&self.quarantined_at.unwrap_or(0).to_le_bytes());
        b.extend_from_slice(&self.set_version.to_le_bytes());
        b.extend_from_slice(&self.object_count.to_le_bytes());
        b.push(u8::from(self.mirror_written));
        let set = self.set.encode()?;
        count(&mut b, set.len())?;
        b.extend(set);
        let chunks = self.set.full_chunks(OwnerKey::generation(
            self.device,
            self.rank,
            self.set_version,
        ))?;
        count(&mut b, chunks.len())?;
        for chunk in chunks {
            count(&mut b, chunk.len())?;
            b.extend(chunk);
        }
        Ok(b)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Invalid> {
        let mut r = Reader(b);
        if r.take(4)? != b"EGM1" || r.u8()? != 1 {
            return Err(Invalid);
        }
        let device = r.array()?;
        let rank = r.u64()?;
        let pub_id = r.array()?;
        let manifest_id = r.array()?;
        let commit_hash = r.array()?;
        let head_hash = r.array()?;
        let published_at = r.u64()?;
        let state = r.u8()?;
        let present = r.u8()?;
        let time = r.u64()?;
        let quarantined_at = match (present, time) {
            (0, 0) => None,
            (1, t) => Some(t),
            _ => return Err(Invalid),
        };
        let set_version = r.u32()?;
        let object_count = r.u64()?;
        let mirror_written = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Invalid),
        };
        let n = r.count(1)?;
        let set = GenSet::decode(r.take(n)?)?;
        let n = r.count(4)?;
        let mut chunks = Vec::new();
        for _ in 0..n {
            let len = r.count(1)?;
            chunks.push(r.take(len)?.to_vec());
        }
        r.done()?;
        let full = idset::read(
            OwnerKey::generation(device, rank, set_version),
            1,
            n as u32,
            idset::content_digest(&set.full),
            |i| chunks.get(i as usize).cloned(),
        )
        .map_err(|_| Invalid)?;
        if full != set.full {
            return Err(Invalid);
        }
        let out = Self {
            device,
            rank,
            pub_id,
            manifest_id,
            commit_hash,
            head_hash,
            published_at,
            state,
            quarantined_at,
            set_version,
            object_count,
            mirror_written,
            set,
        };
        out.validate()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{genset::Section, publish_wire::MAX_CLOSURE};
    use super::*;

    #[test]
    fn largest_generation_mirror_roundtrips_in_four_full_id_chunks() {
        let full: Vec<Id> = (0..u128::from(MAX_CLOSURE))
            .map(u128::to_be_bytes)
            .collect();
        let mirror = GenerationMirror {
            device: [1; 16],
            rank: 1,
            pub_id: [2; 16],
            manifest_id: full[0],
            commit_hash: [4; 32],
            head_hash: [5; 32],
            published_at: 6,
            state: 0,
            quarantined_at: None,
            set_version: 0,
            object_count: MAX_CLOSURE,
            mirror_written: true,
            set: GenSet {
                manifest: full[0],
                full,
                sections: vec![
                    Section {
                        entry_pseudonym: [0; 16],
                        disposition: 0,
                        positions: vec![0],
                    },
                    Section {
                        entry_pseudonym: [1; 16],
                        disposition: 0,
                        positions: (1..MAX_CLOSURE as u32).collect(),
                    },
                ],
            },
        };
        let owner = OwnerKey::generation(mirror.device, mirror.rank, mirror.set_version);
        let chunks = mirror.set.full_chunks(owner).unwrap();
        assert_eq!(chunks.len(), 4);
        assert!(chunks
            .iter()
            .all(|chunk| chunk.len() == idset::HEADER_LEN + idset::IDSET_CHUNK_IDS * 16));
        let bytes = mirror.encode().unwrap();
        assert_eq!(GenerationMirror::decode(&bytes).unwrap(), mirror);
    }

    #[test]
    fn generation_mirror_versioned_vector() {
        let set = GenSet {
            manifest: [3; 16],
            full: vec![[3; 16]],
            sections: vec![Section {
                entry_pseudonym: [0; 16],
                disposition: 0,
                positions: vec![0],
            }],
        };
        let m = GenerationMirror {
            device: [1; 16],
            rank: 0x0807060504030201,
            pub_id: [2; 16],
            manifest_id: [3; 16],
            commit_hash: [4; 32],
            head_hash: [5; 32],
            published_at: 6,
            state: 0,
            quarantined_at: None,
            set_version: 7,
            object_count: 1,
            mirror_written: true,
            set,
        };
        let b = m.encode().unwrap();
        let header = [
            b"EGM1".as_slice(),
            &[1],
            &[1; 16],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[2; 16],
            &[3; 16],
            &[4; 32],
            &[5; 32],
            &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0; 8],
            &[7, 0, 0, 0],
            &[1, 0, 0, 0, 0, 0, 0, 0, 1],
        ]
        .concat();
        assert_eq!(&b[..header.len()], header);
        assert_eq!(GenerationMirror::decode(&b).unwrap(), m);
        let mut bad = b.clone();
        bad[4] = 2;
        assert!(GenerationMirror::decode(&bad).is_err());
        let mut bad = b.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(GenerationMirror::decode(&bad).is_err());
        for n in 0..b.len() {
            assert!(GenerationMirror::decode(&b[..n]).is_err());
        }
    }
}
