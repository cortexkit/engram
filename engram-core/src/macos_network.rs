//! Cache the Network.framework path properties reported by macOS.

use block2::{global_block, Block};
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Once;

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    fn nw_path_monitor_create() -> *mut c_void;
    fn nw_path_monitor_set_queue(monitor: *mut c_void, queue: *mut c_void);
    fn nw_path_monitor_set_update_handler(
        monitor: *mut c_void,
        handler: &Block<dyn Fn(*mut c_void)>,
    );
    fn nw_path_monitor_start(monitor: *mut c_void);
    fn nw_path_is_expensive(path: *mut c_void) -> bool;
    fn nw_path_is_constrained(path: *mut c_void) -> bool;
    fn nw_release(object: *mut c_void);
}

// libdispatch is part of libSystem, which is already linked on macOS.
unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
}

static START: Once = Once::new();
const HAS_PATH: u8 = 1 << 0;
const EXPENSIVE: u8 = 1 << 1;
const CONSTRAINED: u8 = 1 << 2;
// Keep both flags in one atomic so readers see properties of the same path.
static LATEST: AtomicU8 = AtomicU8::new(0);

global_block! {
    static PATH_UPDATED = |path: *mut c_void| {
        // SAFETY: Network.framework supplies a valid path to its update handler.
        // Read it during the callback; don't keep the borrowed path afterward.
        let (expensive, constrained) = unsafe {
            (nw_path_is_expensive(path), nw_path_is_constrained(path))
        };
        let flags = HAS_PATH | if expensive { EXPENSIVE } else { 0 }
            | if constrained { CONSTRAINED } else { 0 };
        LATEST.store(flags, Ordering::Relaxed);
    };
}

/// Start the process-wide monitor, without waiting for the first path update.
pub fn start_path_monitor() {
    START.call_once(|| {
        // SAFETY: The constructor has no preconditions and returns an owned
        // monitor or null. Check for null before passing it on.
        let monitor = unsafe { nw_path_monitor_create() };
        if monitor.is_null() {
            return;
        }
        // SAFETY: The label is NUL-terminated and null selects a serial queue.
        // Serial delivery keeps older callbacks from overwriting newer ones.
        let queue = unsafe {
            dispatch_queue_create(c"io.cortexkit.engram.network".as_ptr(), std::ptr::null())
        };
        if queue.is_null() {
            // SAFETY: The monitor owns one reference and has not started yet.
            unsafe { nw_release(monitor) };
            return;
        }
        // SAFETY: Both objects are valid and we configure them before starting.
        // The block is static. Retain the single monitor and its queue for the
        // process lifetime so callbacks can keep the cost current between ticks.
        unsafe {
            nw_path_monitor_set_queue(monitor, queue);
            nw_path_monitor_set_update_handler(monitor, &PATH_UPDATED);
            nw_path_monitor_start(monitor);
        }
    });
}

/// The latest (expensive, constrained) flags, or `None` until a path arrives.
pub fn path_cost() -> Option<(bool, bool)> {
    start_path_monitor();
    let flags = LATEST.load(Ordering::Relaxed);
    (flags & HAS_PATH != 0).then_some((flags & EXPENSIVE != 0, flags & CONSTRAINED != 0))
}
