//! Test scheduling only: production-strength KDFs share one memory slot across
//! test processes. The file lock is released even when a test panics or exits.
//! A resource-budgeted gate can assign independent slot directories to shards;
//! children inherit their shard's slot without isolating the Worker build lock.
use std::{fs::File, path::Path, sync::Arc};

thread_local! {
    static HELD: std::cell::RefCell<std::sync::Weak<File>> = const { std::cell::RefCell::new(std::sync::Weak::new()) };
}

pub(crate) fn lock_path() -> std::path::PathBuf {
    std::env::var_os("ENGRAM_TEST_KDF_SLOT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("engram-production-kdf-test.lock")
}

pub(crate) fn kdf() -> Arc<File> {
    kdf_at(&lock_path())
}

fn kdf_at(path: &Path) -> Arc<File> {
    HELD.with(|held| {
        if let Some(lock) = held.borrow().upgrade() {
            return lock;
        }
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap();
        file.lock().expect("acquire production KDF test slot");
        let lock = Arc::new(file);
        *held.borrow_mut() = Arc::downgrade(&lock);
        lock
    })
}

#[test]
fn production_kdf_slot_excludes_a_second_lock_and_releases_on_drop() {
    // A waiter on the shared slot could acquire it before the final probe.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("engram-kdf-{}-{nonce}.lock", std::process::id()));
    let slot = kdf_at(&path);
    let probe = File::options().read(true).write(true).open(&path).unwrap();
    assert!(
        matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "production KDF slot did not exclude a second lock"
    );
    let nested = kdf_at(&path);
    drop(slot);
    assert!(matches!(
        probe.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(nested);
    probe
        .try_lock()
        .expect("dropping final guard releases the KDF slot");
    drop(probe);
    std::fs::remove_file(path).unwrap();
}
