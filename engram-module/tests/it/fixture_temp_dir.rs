use std::{
    fs,
    path::Path,
    sync::{atomic::AtomicU64, Barrier},
};

use crate::support::unique_temp_dir_in;

const REUSED_PID: u32 = 42;

fn assert_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    #[cfg(windows)]
    engram_core::private_fs::verify_private(path).unwrap();
}

#[test]
fn reused_pid_skips_the_store_left_by_an_unclean_exit() {
    let sandbox = tempfile::tempdir_in(crate::support::temp_root()).unwrap();
    let root = sandbox.path();
    let relative_store = Path::new("data/cortexkit/engram/store.db");
    let stale_dir = root.join("eg-42-0");
    let stale_store = stale_dir.join(relative_store);
    cortexkit_lease::create_private_dir(&stale_dir).unwrap();
    fs::create_dir_all(stale_store.parent().unwrap()).unwrap();
    fs::write(&stale_store, b"leftover store").unwrap();

    let dir = unique_temp_dir_in(root, "eg", REUSED_PID, &AtomicU64::new(0)).unwrap();
    assert_ne!(dir, stale_dir, "an occupied name must not be reused");
    assert_eq!(dir, root.join("eg-42-1"));
    assert!(!dir.join(relative_store).exists());
    assert_private(&dir);

    fs::remove_dir_all(dir).unwrap();
    assert_eq!(fs::read(stale_store).unwrap(), b"leftover store");
}

#[test]
fn competing_fixtures_with_the_same_candidates_own_different_directories() {
    let sandbox = tempfile::tempdir_in(crate::support::temp_root()).unwrap();
    let start = Barrier::new(2);
    let acquire = || {
        let counter = AtomicU64::new(0);
        start.wait();
        unique_temp_dir_in(sandbox.path(), "eg", REUSED_PID, &counter).unwrap()
    };
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(acquire);
        let second = scope.spawn(acquire);
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_ne!(first, second);
    assert_private(&first);
    assert_private(&second);

    fs::remove_dir_all(first).unwrap();
    assert!(second.is_dir(), "the other fixture survives cleanup");
}
