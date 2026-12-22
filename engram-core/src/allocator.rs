//! Giving freed heap memory back to the operating system.
//!
//! Allocators keep freed memory for reuse, and the system counts it as the
//! process's own. After a backup that needed gigabytes, a daemon that then
//! idles for a day would hold on to them, dirty or swapped out. engram-module
//! forbids unsafe code, so the platform calls live here.

/// Ask the C allocator to return its free memory to the system. Rust, SQLite
/// and zstd all allocate from it.
///
/// This only touches memory that is already free, so it is safe at any time.
/// It takes the allocator's locks and its cost grows with the amount of free
/// memory, so call it once after a large job, not in a loop.
///
/// Does nothing on Windows and macOS. `_heapmin` released nothing on Windows
/// (68 MiB of freed blocks stayed committed). `malloc_zone_pressure_relief` is the
/// equivalent on macOS, but on macOS 27.2 it returned 0 and released nothing:
/// 395 MiB of freed blocks stayed in the process's footprint before and after
/// the call, for all zones and for each one. macOS only gives freed memory
/// back early if the process is started with `MallocSpaceEfficient=1`, which
/// it reads at launch.
#[allow(unsafe_code)]
pub fn release_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use std::ffi::c_int;
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> c_int;
        }
        // SAFETY: malloc_trim locks each arena itself and takes no pointer.
        // The argument is the free space to leave at the top of the heap.
        unsafe { malloc_trim(0) };
    }
}
