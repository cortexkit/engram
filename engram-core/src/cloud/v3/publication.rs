//! Publication declaration stream and bounded transport pages. Stream records
//! may cross page boundaries; concatenate payloads before decoding. The chain
//! retains v2's u64 big-endian identity/count/index framing, with a v3 domain.
//! Transport page indices and upload wire lengths are u64 little-endian; stream
//! counts and section member counts are u32 little-endian.

use super::{
    codec::{count, Invalid, Reader},
    idset, Id,
};
use crate::client_ops::PublishClaim;

pub use super::codec::Invalid as PublicationInvalid;
pub const PAGE_MAX: usize = 1 << 20;
pub const PAGE_HEADER: usize = 4 + 16 + 8 + 32;
pub const COMMITMENT_DOMAIN: &str = "engram publication declaration v3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub pseudonym: Id,
    /// 0 captured, 1 skipped, 2 excluded.
    pub disposition: u8,
    pub members: Vec<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    pub claim: PublishClaim,
    pub batch_id: Id,
    pub receipt: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub entries: Vec<Entry>,
    pub uploads: Vec<Upload>,
}

impl Declaration {
    pub fn validate(&self) -> Result<(), Invalid> {
        if !self
            .entries
            .windows(2)
            .all(|e| e[0].pseudonym < e[1].pseudonym)
            || !self
                .uploads
                .windows(2)
                .all(|u| u[0].claim.object_id < u[1].claim.object_id)
            || self.entries.iter().any(|e| {
                e.disposition > 2
                    || (e.disposition != 0 && !e.members.is_empty())
                    || !idset::sorted(&e.members)
            })
        {
            return Err(Invalid);
        }
        Ok(())
    }

    /// Counts are u32 LE. All entry descriptors precede all captured-entry
    /// sections, followed by upload tuples (16+1+8+32+16+16 bytes each).
    pub fn encode(&self) -> Result<Vec<u8>, Invalid> {
        self.validate()?;
        let mut b = Vec::new();
        count(&mut b, self.entries.len())?;
        count(&mut b, self.uploads.len())?;
        for e in &self.entries {
            b.extend_from_slice(&e.pseudonym);
            b.push(e.disposition);
            count(&mut b, e.members.len())?;
        }
        for e in &self.entries {
            for id in &e.members {
                b.extend_from_slice(id);
            }
        }
        for u in &self.uploads {
            b.extend_from_slice(&u.claim.object_id);
            b.push(u.claim.object_type);
            b.extend_from_slice(&u.claim.wire_len.to_le_bytes());
            b.extend_from_slice(&u.claim.wire_b3);
            b.extend_from_slice(&u.batch_id);
            b.extend_from_slice(&u.receipt);
        }
        Ok(b)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Invalid> {
        let mut r = Reader(b);
        let n = r.count(21)?;
        let m = r.count(89)?;
        let mut entries = Vec::with_capacity(n);
        let mut sizes = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push(Entry {
                pseudonym: r.array()?,
                disposition: r.u8()?,
                members: Vec::new(),
            });
            sizes.push(r.u32()?);
        }
        for (e, n) in entries.iter_mut().zip(sizes) {
            if n as usize > r.0.len() / 16 {
                return Err(Invalid);
            }
            // The Worker decodes the largest declarations close to its memory
            // limit, and a growing vector holds up to twice what it needs.
            e.members.reserve_exact(n as usize);
            for _ in 0..n {
                e.members.push(r.array()?);
            }
        }
        let mut uploads = Vec::with_capacity(m);
        for _ in 0..m {
            uploads.push(Upload {
                claim: PublishClaim {
                    object_id: r.array()?,
                    object_type: r.u8()?,
                    wire_len: r.u64()?,
                    wire_b3: r.array()?,
                },
                batch_id: r.array()?,
                receipt: r.array()?,
            });
        }
        r.done()?;
        let out = Self { entries, uploads };
        out.validate()?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub pub_id: Id,
    pub page_index: u64,
    pub control_head: [u8; 32],
    pub payload: Vec<u8>,
}

impl Page {
    pub fn encode(&self) -> Result<Vec<u8>, Invalid> {
        if self.payload.len() > PAGE_MAX - PAGE_HEADER {
            return Err(Invalid);
        }
        let mut b = b"ECP3".to_vec();
        b.extend_from_slice(&self.pub_id);
        b.extend_from_slice(&self.page_index.to_le_bytes());
        b.extend_from_slice(&self.control_head);
        b.extend_from_slice(&self.payload);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Invalid> {
        if b.len() > PAGE_MAX {
            return Err(Invalid);
        }
        let mut r = Reader(b);
        if r.take(4)? != b"ECP3" {
            return Err(Invalid);
        }
        Ok(Self {
            pub_id: r.array()?,
            page_index: r.u64()?,
            control_head: r.array()?,
            payload: r.0.to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub entries: u64,
    pub members: u64,
    pub uploads: u64,
}

pub fn chain_start(pub_id: Id, device: Id, rank: u64, counts: Counts) -> [u8; 32] {
    let mut b = Vec::new();
    b.extend_from_slice(&pub_id);
    b.extend_from_slice(&device);
    for n in [rank, counts.entries, counts.members, counts.uploads] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    blake3::derive_key(COMMITMENT_DOMAIN, &b)
}

pub fn fold_page(running: &[u8; 32], page_index: u64, page_bytes: &[u8]) -> [u8; 32] {
    let mut b = page_index.to_be_bytes().to_vec();
    b.extend_from_slice(page_bytes);
    *blake3::keyed_hash(running, &b).as_bytes()
}

pub fn commitment(
    pub_id: Id,
    device: Id,
    rank: u64,
    counts: Counts,
    control_head: [u8; 32],
    pages: &[Vec<u8>],
) -> Result<[u8; 32], Invalid> {
    let mut running = chain_start(pub_id, device, rank, counts);
    for (index, b) in pages.iter().enumerate() {
        let p = Page::decode(b)?;
        if p.pub_id != pub_id || p.control_head != control_head || p.page_index != index as u64 {
            return Err(Invalid);
        }
        running = fold_page(&running, index as u64, b);
    }
    Ok(running)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_stream_page_and_commitment_vectors() {
        let stream = [
            &[1, 0, 0, 0, 1, 0, 0, 0][..],
            &[1; 16],
            &[0, 1, 0, 0, 0],
            &[2; 16],
            &[2; 16],
            &[3, 8, 7, 6, 5, 4, 3, 2, 1],
            &[4; 32],
            &[5; 16],
            &[6; 16],
        ]
        .concat();
        let d = Declaration {
            entries: vec![Entry {
                pseudonym: [1; 16],
                disposition: 0,
                members: vec![[2; 16]],
            }],
            uploads: vec![Upload {
                claim: PublishClaim {
                    object_id: [2; 16],
                    object_type: 3,
                    wire_len: 0x0102030405060708,
                    wire_b3: [4; 32],
                },
                batch_id: [5; 16],
                receipt: [6; 16],
            }],
        };
        assert_eq!(d.encode().unwrap(), stream);
        assert_eq!(Declaration::decode(&stream).unwrap(), d);
        let p = Page {
            pub_id: [7; 16],
            page_index: 0,
            control_head: [8; 32],
            payload: stream.clone(),
        };
        let vector = [b"ECP3".as_slice(), &[7; 16], &[0; 8], &[8; 32], &stream].concat();
        assert_eq!(p.encode().unwrap(), vector);
        assert_eq!(Page::decode(&vector).unwrap(), p);
        let counts = Counts {
            entries: 1,
            members: 1,
            uploads: 1,
        };
        let start = chain_start([7; 16], [9; 16], 0x0102030405060708, counts);
        let material = [
            &[7; 16][..],
            &[9; 16],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[0, 0, 0, 0, 0, 0, 0, 1],
            &[0, 0, 0, 0, 0, 0, 0, 1],
            &[0, 0, 0, 0, 0, 0, 0, 1],
        ]
        .concat();
        assert_eq!(
            start,
            blake3::derive_key("engram publication declaration v3", &material)
        );
        let want = *blake3::keyed_hash(&start, &[&[0; 8][..], &vector].concat()).as_bytes();
        assert_eq!(
            commitment(
                [7; 16],
                [9; 16],
                0x0102030405060708,
                counts,
                [8; 32],
                std::slice::from_ref(&vector)
            )
            .unwrap(),
            want
        );
        let pages: Vec<Vec<u8>> = stream
            .chunks(17)
            .enumerate()
            .map(|(index, bytes)| {
                Page {
                    pub_id: [7; 16],
                    page_index: index as u64,
                    control_head: [8; 32],
                    payload: bytes.to_vec(),
                }
                .encode()
                .unwrap()
            })
            .collect();
        let mut expected = start;
        let mut joined = Vec::new();
        for (index, b) in pages.iter().enumerate() {
            expected =
                *blake3::keyed_hash(&expected, &[&(index as u64).to_be_bytes()[..], b].concat())
                    .as_bytes();
            joined.extend(Page::decode(b).unwrap().payload);
        }
        assert_eq!(Declaration::decode(&joined).unwrap(), d);
        assert_eq!(
            commitment(
                [7; 16],
                [9; 16],
                0x0102030405060708,
                counts,
                [8; 32],
                &pages
            )
            .unwrap(),
            expected
        );
        for offset in [4, 20, 28] {
            let mut bad = vector.clone();
            bad[offset] ^= 1;
            assert!(commitment([7; 16], [9; 16], 1, counts, [8; 32], &[bad]).is_err());
        }
        for n in 0..stream.len() {
            assert!(Declaration::decode(&stream[..n]).is_err());
        }
        let mut bad = d;
        bad.entries[0].members = vec![[2; 16], [1; 16]];
        assert!(bad.encode().is_err());
        assert!(Page {
            payload: vec![0; PAGE_MAX],
            ..p
        }
        .encode()
        .is_err());
    }
}
