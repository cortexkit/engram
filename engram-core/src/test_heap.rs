//! Test-only heap accounting for this crate's unit tests.
//!
//! A counting global allocator tracks live Rust heap bytes per thread while a
//! measurement is open, so tests can show that a reader, hasher or loader does
//! not copy or load a large input. Counting per thread keeps tests running in
//! parallel, and memory the allocator keeps after a free, out of the result,
//! which process-wide resident-memory figures cannot do.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountingAllocator;

std::thread_local! {
    /// (live bytes, peak live bytes) since the measurement on this thread
    /// started; `None` when no measurement is open.
    static HEAP: Cell<Option<(isize, isize)>> = const { Cell::new(None) };
}

fn track(delta: isize) {
    // `try_with`: the allocator also runs while thread-local storage is being
    // torn down, when the counter may no longer be reachable.
    let _ = HEAP.try_with(|heap| {
        if let Some((live, peak)) = heap.get() {
            let live = live + delta;
            heap.set(Some((live, peak.max(live))));
        }
    });
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            track(layout.size() as isize);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            track(layout.size() as isize);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        track(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, size) };
        if !new.is_null() {
            track(size as isize - layout.size() as isize);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Heap use of one measured closure on the calling thread, in bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeapUse {
    /// The highest live heap reached above the starting point.
    pub peak: usize,
    /// How far that peak rose above the heap still live at the end: the
    /// largest transient allocation, excluding what the result keeps.
    pub transient: usize,
}

/// Run `f` and report its heap use on this thread.
pub(crate) fn measure<T>(f: impl FnOnce() -> T) -> (T, HeapUse) {
    let previous = HEAP.with(|heap| heap.replace(Some((0, 0))));
    assert!(previous.is_none(), "heap measurements do not nest");
    let result = f();
    let (live, peak) = HEAP
        .with(|heap| heap.replace(None))
        .expect("measurement open");
    let heap = HeapUse {
        peak: peak.max(0) as usize,
        transient: (peak - live).max(0) as usize,
    };
    (result, heap)
}
