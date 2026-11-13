//! Structure sizes, not process or isolate peaks, for the cleanup baseline.
use engram_core::cloud::v3::store::{Candidate, Object};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicIsize, Ordering};

struct Meter;
static LIVE: AtomicIsize = AtomicIsize::new(0);
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Meter = Meter;

#[test]
fn cleanup_whole_collection_structure_sizes() {
    for count in [50_000usize, 500_000] {
        let before = LIVE.load(Ordering::Relaxed);
        let candidates: Vec<_> = (0..count)
            .map(|n| Candidate {
                object: Object {
                    id: (n as u128).to_be_bytes(),
                    wire_len: 1,
                    uploaded_at: 1,
                },
                first_seen: 1,
                uncharged: true,
                abandoned: false,
            })
            .collect();
        let vector = LIVE.load(Ordering::Relaxed) - before;
        let map_before = LIVE.load(Ordering::Relaxed);
        let map: BTreeMap<_, _> = candidates
            .iter()
            .cloned()
            .map(|c| (c.object.id, c))
            .collect();
        let map_bytes = LIVE.load(Ordering::Relaxed) - map_before;
        let set_before = LIVE.load(Ordering::Relaxed);
        let scanned: BTreeSet<_> = candidates.iter().map(|c| c.object.id).collect();
        let set_bytes = LIVE.load(Ordering::Relaxed) - set_before;
        eprintln!("CLEANUP_STRUCTURE count={count} candidate_vec_bytes={vector} candidate_map_bytes={map_bytes} scanned_set_bytes={set_bytes} candidate_size={}", std::mem::size_of::<Candidate>());
        assert_eq!(map.len(), count);
        assert_eq!(scanned.len(), count);
        assert!(vector >= (count * std::mem::size_of::<Candidate>()) as isize);
    }
}
