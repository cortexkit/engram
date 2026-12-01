#![cfg(feature = "client")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{File, OpenOptions};
use std::io::Seek;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use engram_core::archive_file::{
    write_archive, AccountKey, ArchiveLabel, ArchiveManifest, ArchiveReader, OpenKey,
    SealProtection,
};
use engram_core::hub_cut::{ManifestItem, Midstate, FRAME_WIRE_LEN};
use engram_core::session_index::RunningSha256;
use sha2::{Digest, Sha256};

const STREAM_LEN: u64 = 64 * 1024 * 1024;
const LIMIT: usize = 4 * FRAME_WIRE_LEN;

struct CountHeap;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: CountHeap = CountHeap;

unsafe impl GlobalAlloc for CountHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the allocator caller supplies a valid layout for System.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(live, Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: this pointer and its layout came from System via alloc.
        unsafe { System.dealloc(ptr, layout) };
    }
}

fn measure<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let result = operation();
    (result, PEAK.load(Relaxed).saturating_sub(before))
}

struct TempArchive(PathBuf);

impl TempArchive {
    fn create() -> (Self, File) {
        let mut suffix = [0; 8];
        getrandom::getrandom(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "engram-archive-memory-{:016x}.ckagent",
            u64::from_le_bytes(suffix)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        (Self(path), file)
    }
}

impl Drop for TempArchive {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn generated_byte(offset: u64) -> u8 {
    (offset ^ (offset >> 8) ^ (offset >> 16) ^ (offset >> 24)) as u8
}

fn expected_digest() -> [u8; 32] {
    let mut sha = Sha256::new();
    let mut block = [0; 8192];
    for offset in (0..STREAM_LEN).step_by(block.len()) {
        for (i, byte) in block.iter_mut().enumerate() {
            *byte = generated_byte(offset + i as u64);
        }
        sha.update(block);
    }
    sha.finalize().into()
}

#[test]
fn archive_file_streaming_memory_is_bounded() {
    let archive_id = [0x11; 16];
    let account = || AccountKey {
        account_id: [0x22; 16],
        epoch: 5,
        master_key: &[0x33; 32],
    };
    let manifest = ArchiveManifest::new(
        archive_id,
        vec![ManifestItem {
            digest: expected_digest(),
            end_offset: STREAM_LEN,
            floor: 0,
            index: 0,
            midstate: Midstate {
                chaining: RunningSha256::new().chaining_value(),
                tail: vec![],
            },
            plain_length: STREAM_LEN,
            records: vec![(1, STREAM_LEN)],
            seq_head: 1,
            session_ref: [0x44; 16],
            stream: "reserved:runner".into(),
        }],
        ArchiveLabel {
            agent_id: "agent".into(),
            name: "Agent".into(),
            computer_name: "Computer".into(),
            avatar_fingerprint: None,
            participants: vec![],
        },
    );
    let (_temp, mut file) = TempArchive::create();
    let (result, seal_peak) = measure(|| {
        write_archive(
            &mut file,
            &manifest,
            100,
            SealProtection::AccountKeys(account()),
            |_, range| Ok(range.map(generated_byte).collect()),
        )
    });
    result.unwrap();
    file.rewind().unwrap();
    let (len, open_peak) = measure(|| {
        let mut archive = ArchiveReader::read_header(file, Some(archive_id))
            .unwrap()
            .open(OpenKey::AccountKeys(Some(account())))
            .unwrap();
        let mut offset = 0;
        archive
            .open_stream(0, |bytes| {
                for &byte in bytes {
                    assert_eq!(byte, generated_byte(offset));
                    offset += 1;
                }
            })
            .unwrap();
        offset
    });
    assert_eq!(len, STREAM_LEN);
    eprintln!("64 MiB archive peak heap growth: sealing {seal_peak} B, opening {open_peak} B (limit {LIMIT} B)");
    assert!(
        seal_peak <= LIMIT,
        "seal heap growth {seal_peak} B exceeds {LIMIT} B"
    );
    assert!(
        open_peak <= LIMIT,
        "open heap growth {open_peak} B exceeds {LIMIT} B"
    );
}
