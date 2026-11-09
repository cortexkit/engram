//! EGS1: magic, manifest[16], full_count:u32, section_count:u32, full ids,
//! section table (pseudonym[16], disposition:u8, count:u32, offset:u32),
//! then packed u32 positions. Offsets count positions, not bytes. All integers
//! are little-endian. The `full` ids can also be stored as owner-keyed IdSet chunks.

use super::{
    codec::{count, Invalid, Reader},
    idset, Id,
};

pub use super::codec::Invalid as GenSetInvalid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub entry_pseudonym: Id,
    /// 0 captured, 1 skipped, 2 excluded. Only captured entries have members.
    pub disposition: u8,
    pub positions: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenSet {
    pub manifest: Id,
    pub full: Vec<Id>,
    /// Section zero uses the zero pseudonym and captured disposition. Its only
    /// member is the manifest; entry ordering starts at section one.
    pub sections: Vec<Section>,
}

impl GenSet {
    pub fn full_chunks(&self, owner: idset::OwnerKey) -> Result<Vec<Vec<u8>>, Invalid> {
        self.validate()?;
        idset::encode(owner, 1, &self.full).map_err(|_| Invalid)
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        if !idset::sorted(&self.full) || self.sections.is_empty() {
            return Err(Invalid);
        }
        let root = &self.sections[0];
        if root.entry_pseudonym != [0; 16]
            || root.disposition != 0
            || root.positions.len() != 1
            || self.full.get(root.positions[0] as usize) != Some(&self.manifest)
        {
            return Err(Invalid);
        }
        if !self.sections[1..]
            .windows(2)
            .all(|s| s[0].entry_pseudonym < s[1].entry_pseudonym)
        {
            return Err(Invalid);
        }
        let mut covered = vec![false; self.full.len()];
        for section in &self.sections {
            if section.disposition > 2
                || (section.disposition != 0 && !section.positions.is_empty())
                || !section.positions.windows(2).all(|p| p[0] < p[1])
            {
                return Err(Invalid);
            }
            for &p in &section.positions {
                *covered.get_mut(p as usize).ok_or(Invalid)? = true;
            }
        }
        if covered.contains(&false) {
            return Err(Invalid);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Invalid> {
        self.validate()?;
        let mut b = b"EGS1".to_vec();
        b.extend_from_slice(&self.manifest);
        count(&mut b, self.full.len())?;
        count(&mut b, self.sections.len())?;
        for id in &self.full {
            b.extend_from_slice(id);
        }
        let mut offset = 0usize;
        for s in &self.sections {
            b.extend_from_slice(&s.entry_pseudonym);
            b.push(s.disposition);
            count(&mut b, s.positions.len())?;
            count(&mut b, offset)?;
            offset = offset.checked_add(s.positions.len()).ok_or(Invalid)?;
        }
        for s in &self.sections {
            for p in &s.positions {
                b.extend_from_slice(&p.to_le_bytes());
            }
        }
        Ok(b)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Invalid> {
        let mut r = Reader(b);
        if r.take(4)? != b"EGS1" {
            return Err(Invalid);
        }
        let manifest = r.array()?;
        let n = r.count(16)?;
        let section_count = r.count(25)?;
        let full = (0..n).map(|_| r.array()).collect::<Result<Vec<Id>, _>>()?;
        let mut sections = Vec::new();
        let mut counts = Vec::new();
        let mut end = 0u32;
        for _ in 0..section_count {
            let entry_pseudonym = r.array()?;
            let disposition = r.u8()?;
            let n = r.u32()?;
            if r.u32()? != end {
                return Err(Invalid);
            }
            end = end.checked_add(n).ok_or(Invalid)?;
            sections.push(Section {
                entry_pseudonym,
                disposition,
                positions: Vec::new(),
            });
            counts.push(n);
        }
        if end as usize > r.0.len() / 4 {
            return Err(Invalid);
        }
        for (s, n) in sections.iter_mut().zip(counts) {
            for _ in 0..n {
                s.positions.push(r.u32()?);
            }
        }
        r.done()?;
        let set = Self {
            manifest,
            full,
            sections,
        };
        set.validate()?;
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn genset_vector_and_section_rules() {
        let set = GenSet {
            manifest: [2; 16],
            full: vec![[1; 16], [2; 16]],
            sections: vec![
                Section {
                    entry_pseudonym: [0; 16],
                    disposition: 0,
                    positions: vec![1],
                },
                Section {
                    entry_pseudonym: [3; 16],
                    disposition: 0,
                    positions: vec![0, 1],
                },
                Section {
                    entry_pseudonym: [4; 16],
                    disposition: 2,
                    positions: vec![],
                },
            ],
        };
        let expected = [
            b"EGS1".as_slice(),
            &[2; 16],
            &[2, 0, 0, 0, 3, 0, 0, 0],
            &[1; 16],
            &[2; 16],
            &[0; 16],
            &[0, 1, 0, 0, 0, 0, 0, 0, 0],
            &[3; 16],
            &[0, 2, 0, 0, 0, 1, 0, 0, 0],
            &[4; 16],
            &[2, 0, 0, 0, 0, 3, 0, 0, 0],
            &[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
        ]
        .concat();
        assert_eq!(set.encode().unwrap(), expected);
        assert_eq!(GenSet::decode(&expected).unwrap(), set);
        let mut bad = set.clone();
        bad.sections[0].positions = vec![0];
        assert!(bad.encode().is_err());
        let mut bad = set.clone();
        bad.sections[1].positions = vec![1, 0];
        assert!(bad.encode().is_err());
        let mut bad = set.clone();
        bad.sections[1].positions = vec![0, 1, 2];
        assert!(bad.encode().is_err());
        let mut bad = set.clone();
        bad.sections[2].positions = vec![0];
        assert!(bad.encode().is_err());
        let mut bad = set.clone();
        bad.sections.swap(1, 2);
        assert!(bad.encode().is_err());
        let mut bad = set.clone();
        bad.sections[1].positions = vec![1];
        assert!(bad.encode().is_err());
        let mut bad = set.clone();
        bad.sections[2].disposition = 3;
        assert!(bad.encode().is_err());
        let mut bad = expected.clone();
        bad[81] = 1;
        assert!(GenSet::decode(&bad).is_err());
        for n in 0..expected.len() {
            assert!(GenSet::decode(&expected[..n]).is_err());
        }
        let mut bad = expected.clone();
        bad.push(0);
        assert!(GenSet::decode(&bad).is_err());
    }
}
