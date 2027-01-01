//! Damage where a test wants it: at the page that holds certain bytes.

use std::path::Path;

use cortexkit_store::repair::kit::{Damager, PageUse};

use super::{sample::Sample, *};
use crate::{tests::descriptor_at, EngramStore};

/// The pages of a closed store.
pub(super) struct Pages(Damager);

impl Pages {
    pub(super) fn of(sample: &Sample) -> Self {
        Self::at(&sample.path())
    }

    pub(super) fn at(path: &Path) -> Self {
        Self(Damager::new(path, 1).unwrap())
    }

    /// The pages with rows of a table, or entries of an index, that hold `bytes`.
    pub(super) fn with(&self, owner: &str, bytes: &[u8]) -> Vec<u32> {
        let leaves = self.0.pages_of(owner, PageUse::Leaf);
        assert!(!leaves.is_empty(), "{owner} has no pages");
        leaves
            .into_iter()
            .filter(|page| find(&self.0.read(*page).unwrap(), bytes).is_some())
            .collect()
    }

    /// Destroy every page of a table that holds `bytes`.
    pub(super) fn destroy(&mut self, owner: &str, bytes: &[u8]) {
        let pages = self.with(owner, bytes);
        assert!(!pages.is_empty(), "{owner} doesn't hold these bytes");
        for page in pages {
            self.0.noise(page).unwrap();
        }
    }

    pub(super) fn destroy_page(&mut self, page: u32) {
        self.0.noise(page).unwrap();
    }

    pub(super) fn leaves_of(&self, owners: &[&str]) -> impl Iterator<Item = u32> {
        let leaves = |owner: &&str| self.0.pages_of(owner, PageUse::Leaf);
        owners
            .iter()
            .flat_map(leaves)
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Destroy the only page of a table that leads to others.
    pub(super) fn destroy_inner(&mut self, owner: &str) {
        let inner = self.0.pages_of(owner, PageUse::Inner);
        assert_eq!(inner.len(), 1, "{owner}");
        self.0.noise(inner[0]).unwrap();
    }

    /// Change one byte in the middle of `bytes`, and break another row of the same
    /// page, so that something shows the damage. All other rows of the page still read
    /// well, and nobody can trust them.
    pub(super) fn falsify(&mut self, owner: &str, bytes: &[u8], broken: &[u8]) {
        let pages = self.with(owner, bytes);
        let [page] = pages[..] else {
            panic!("{owner} holds these bytes on {pages:?}");
        };
        let mut content = self.0.read(page).unwrap();
        let at = find(&content, bytes).unwrap();
        content[at + bytes.len() / 2] ^= 0xff;
        self.0.write(page, &content).unwrap();
        self.break_row(owner, page, broken);
    }

    /// Break the first row of a page that holds `broken`, and leave all others as they
    /// are. Nobody can trust them afterwards.
    pub(super) fn break_row(&mut self, owner: &str, page: u32, broken: &[u8]) {
        assert!(self.with(owner, broken).contains(&page), "{owner}");
        let mut content = self.0.read(page).unwrap();
        let broken = find(&content, broken).expect("the other row is on the same page");
        // A page begins with a list that says for each row where it is in the page. Let
        // the entry of the broken row point to the end of the page, where no row is.
        let count = usize::from(u16::from_be_bytes([content[3], content[4]]));
        let place = |content: &[u8], nth: usize| {
            usize::from(u16::from_be_bytes([
                content[8 + 2 * nth],
                content[9 + 2 * nth],
            ]))
        };
        let nth = (0..count)
            .filter(|nth| place(&content, *nth) <= broken)
            .max_by_key(|nth| place(&content, *nth))
            .unwrap();
        content[8 + 2 * nth..10 + 2 * nth].copy_from_slice(&4095u16.to_be_bytes());
        self.0.write(page, &content).unwrap();
    }
}

pub(super) fn find(content: &[u8], bytes: &[u8]) -> Option<usize> {
    content
        .windows(bytes.len())
        .position(|window| window == bytes)
}

/// The end of a repair that puts a new database in place, and the store in it.
pub(super) fn repaired(sample: &mut Sample) -> Counts {
    let end = repair(sample);
    let StoreRepair::Repaired { counts, .. } = end else {
        panic!("{end:?}");
    };
    sample.store = Some(EngramStore::open(&descriptor_at(&sample.dir)).unwrap());
    counts
}

pub(super) fn repair(sample: &Sample) -> StoreRepair {
    repair_with(sample, sample.circumstances())
}

pub(super) fn repair_with(sample: &Sample, circumstances: Circumstances) -> StoreRepair {
    repair_store(&descriptor_at(&sample.dir), circumstances, &mut |_| {}).unwrap()
}

/// The code with which a repair ended.
pub(super) fn ended(end: StoreRepair) -> String {
    match end {
        StoreRepair::Ended(why) => why.code,
        end => panic!("{end:?}"),
    }
}
