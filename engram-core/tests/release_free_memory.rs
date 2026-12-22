//! Runs as its own process, so no other test's allocations move the figures.
#![cfg(feature = "client")]

use engram_core::allocator::release_free_memory;

/// Memory the system charges to this process, in bytes.
#[cfg(target_os = "macos")]
fn footprint() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: the flavour matches the zeroed buffer, which outlives the call.
    let usage = unsafe {
        assert_eq!(
            libc::proc_pid_rusage(
                libc::getpid(),
                libc::RUSAGE_INFO_V4,
                usage.as_mut_ptr().cast()
            ),
            0
        );
        usage.assume_init()
    };
    usage.ri_phys_footprint
}

#[cfg(target_os = "linux")]
fn footprint() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:"));
    let kib = line.unwrap().split_whitespace().nth(1).unwrap();
    kib.parse::<u64>().unwrap() * 1024
}

#[cfg(windows)]
fn footprint() -> u64 {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: the counters are live and exactly `size` bytes long.
    let read = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size) };
    assert_ne!(read, 0);
    counters.PagefileUsage as u64
}

/// Allocate `count` written blocks of `size` bytes and free all but a few, as
/// a backup does: small results outlive the large tables beside them.
fn churn(size: usize, count: usize) -> Vec<Vec<u8>> {
    let mut blocks: Vec<_> = (0..count).map(|_| vec![0x5a_u8; size]).collect();
    let mut index = 0;
    blocks.retain(|_| {
        index += 1;
        index % 4096 == 0
    });
    blocks
}

#[test]
fn freed_memory_goes_back_to_the_system() {
    const MIB: u64 = 1024 * 1024;
    let start = footprint();
    let mut kept = Vec::new();
    for size in [96, 1500, 20_000, 200_000, 3_000_000] {
        kept.push(churn(size, (96 * MIB) as usize / size));
    }
    let freed = footprint();
    let began = std::time::Instant::now();
    release_free_memory();
    let took = began.elapsed();
    let released = footprint();
    println!(
        "start {} MiB, after freeing {} MiB, after release {} MiB, in {took:?}",
        start / MIB,
        freed / MIB,
        released / MIB
    );
    assert!(kept.iter().flatten().all(|block| block[0] == 0x5a));
    // Whatever the allocator did by itself, little may be left of the 480 MiB.
    // Other systems only print their figures: none was seen to release memory.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    assert!(released < start + 48 * MIB, "{released} of {freed} remain");
    // A second call has nothing left to release and must still be harmless.
    release_free_memory();
}
