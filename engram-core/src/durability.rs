//! Publication barriers. A visible rename is not a committed publication until
//! its parent barrier succeeds; callers must retain their retry/recovery intent.

use std::{error::Error, fmt, fs::File, io, path::Path};

/// The new name may be visible, but its persistence could not be confirmed.
#[derive(Debug)]
pub struct DurabilityUnconfirmed {
    pub path: std::path::PathBuf,
    pub source: io::Error,
}

impl fmt::Display for DurabilityUnconfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: durability unconfirmed: {}",
            self.path.display(),
            self.source
        )
    }
}

impl Error for DurabilityUnconfirmed {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

pub fn is_unconfirmed(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<DurabilityUnconfirmed>())
}

fn unconfirmed(path: &Path, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        DurabilityUnconfirmed {
            path: path.into(),
            source,
        },
    )
}

/// Persist a completed writer before publishing its name. The handle must be
/// the writable handle used for the write, never a read-only reopen.
pub fn flush_writer(writer: &File) -> io::Result<()> {
    writer.sync_all()
}

/// Persist creates, deletes and moves in a directory. Unix deliberately does
/// not suppress EINVAL: an unsupported barrier is an error, not durability.
pub fn directory_barrier(directory: &Path) -> io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    TEST_BARRIER
        .with(|slot| {
            if let Some(barrier) = slot.borrow_mut().as_mut() {
                barrier(directory)
            } else {
                Ok(())
            }
        })
        .map_err(|source| unconfirmed(directory, source))?;
    #[cfg(unix)]
    let result = File::open(directory).and_then(|directory| directory.sync_all());
    #[cfg(not(unix))]
    let result = cortexkit_lease::sync_dir(directory);
    result.map_err(|source| unconfirmed(directory, source))
}

/// Refuse an extended ACL on a directory accessed through an open descriptor.
/// Darwin ACL grants are independent of POSIX permission bits and may also be inherited.
#[cfg(target_os = "macos")]
pub fn require_no_extended_acl(directory: &impl std::os::fd::AsFd) -> io::Result<()> {
    use std::{ffi::c_void, os::fd::AsRawFd};

    extern "C" {
        fn acl_get_fd(fd: i32) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> i32;
    }

    // SAFETY: the borrowed descriptor is live; a non-null result is released
    // exactly once. Darwin's acl_get_fd queries the extended ACL.
    unsafe {
        let acl = acl_get_fd(directory.as_fd().as_raw_fd());
        if !acl.is_null() {
            acl_free(acl);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

/// Publish a directory mode and make it durable on the same handle. The final
/// mode may not let us reopen the directory after chmod.
#[cfg(unix)]
pub(crate) fn set_directory_mode(directory: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = std::fs::symlink_metadata(directory)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "not a directory",
        ));
    }
    let handle = File::open(directory)?;
    let opened = handle.metadata()?;
    if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
        return Err(io::Error::other(
            "directory changed before its mode could be set",
        ));
    }
    handle.set_permissions(std::fs::Permissions::from_mode(mode))?;
    handle
        .sync_all()
        .map_err(|source| unconfirmed(directory, source))
}

#[cfg(any(test, feature = "test-support"))]
type TestBarrier = Box<dyn FnMut(&Path) -> io::Result<()>>;

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static TEST_BARRIER: std::cell::RefCell<Option<TestBarrier>> = const { std::cell::RefCell::new(None) };
}

/// Observe or reject the flush that persists directory-entry changes on the
/// current test thread.
#[cfg(any(test, feature = "test-support"))]
pub fn set_test_barrier(barrier: Option<TestBarrier>) {
    TEST_BARRIER.with(|slot| *slot.borrow_mut() = barrier);
}

/// Write, flush, close, replace, then confirm the parent directory. A failed
/// write, flush or rename removes the temporary file and never commits a name.
/// A failed barrier leaves the published name visible and returns the distinct
/// `DurabilityUnconfirmed` error so the caller can retry before recording commit.
pub fn replace(
    temporary: &Path,
    destination: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    replace_using(
        temporary,
        destination,
        write,
        flush_writer,
        rename,
        directory_barrier,
    )
}

fn rename(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        cortexkit_lease::durable_replace(from, to)
    }
    #[cfg(not(windows))]
    std::fs::rename(from, to)
}

fn replace_using(
    temporary: &Path,
    destination: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    flush: impl FnOnce(&File) -> io::Result<()>,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
    barrier: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    if temporary == destination || temporary.parent() != destination.parent() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "replacement requires distinct sibling paths",
        ));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent"))?;
    // Exclusive creation prevents cleanup from deleting an unrelated old temp.
    let mut writer = crate::private_fs::open_options()
        .create_new(true)
        .open(temporary)?;
    let result = write(&mut writer).and_then(|()| flush(&writer));
    drop(writer);
    let result = result.and_then(|()| rename(temporary, destination));
    if let Err(error) = result {
        match crate::restore_fs::remove_file(temporary) {
            Ok(()) => {}
            Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => {}
            Err(cleanup) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error}; removing {}: {cleanup}", temporary.display()),
                ))
            }
        }
        return Err(error);
    }
    barrier(parent).map_err(|source| unconfirmed(destination, source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, io::Write};

    #[cfg(unix)]
    #[test]
    fn directory_mode_barrier_accepts_a_restrictive_final_mode() {
        use std::os::unix::fs::PermissionsExt;

        let path =
            std::env::temp_dir().join(format!("engram-durability-mode-{}", std::process::id()));
        crate::private_fs::create_dir(&path).unwrap();
        set_directory_mode(&path, 0o100).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o100
        );
        std::fs::remove_dir(path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn keystore_replace_retries_while_a_reader_holds_the_destination() {
        use std::{sync::mpsc, thread, time::Duration};
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};

        let root =
            std::env::temp_dir().join(format!("engram-keystore-replace-{}", std::process::id()));
        crate::private_fs::create_dir(&root).unwrap();
        let destination = root.join("keystore.json");
        let temporary = destination.with_extension("tmp-test");
        let mut state = serde_json::json!({
            "account_id": vec![1; 16],
            "keyset_id": vec![2; 16],
            "device_pseudonym": vec![3; 16],
            "wrapper_locator": vec![4; 32],
            "control_head": vec![5; 32],
            "control_seq": 7,
        });
        let old = serde_json::to_vec_pretty(&state).unwrap();
        state["control_head"] = serde_json::json!(vec![6; 32]);
        state["control_seq"] = serde_json::json!(8);
        let new = serde_json::to_vec_pretty(&state).unwrap();
        crate::private_fs::write(&destination, &old).unwrap();

        // Use the same default sharing flags as the keystore reader.
        let reader = File::open(&destination).unwrap();
        let error = replace(&temporary, &destination, |file| file.write_all(&new))
            .expect_err("replacement unexpectedly succeeded with the reader still open");
        assert!(
            matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
            ),
            "expected a Windows sharing or access error, got {error:?}"
        );
        assert_eq!(std::fs::read(&destination).unwrap(), old);
        assert!(!temporary.try_exists().unwrap());

        let (flushed, wait_for_flush) = mpsc::channel();
        let result = thread::scope(|scope| {
            scope.spawn(move || {
                if wait_for_flush.recv().is_ok() {
                    // Briefly overlap publication, not just temporary-file creation.
                    thread::sleep(Duration::from_millis(250));
                }
                drop(reader);
            });
            let contents = &new;
            replace(&temporary, &destination, move |file| {
                file.write_all(contents)?;
                flush_writer(file)?;
                flushed.send(()).unwrap();
                Ok(())
            })
        });
        let published = std::fs::read(&destination).unwrap();
        let temporary_exists = temporary.try_exists().unwrap();
        std::fs::remove_dir_all(root).unwrap();
        result.expect("replacement must succeed once the reader closes");
        assert_eq!(published, new);
        assert!(!temporary_exists);
    }

    #[test]
    fn publication_faults_preserve_state_and_commit_order() {
        for failed_step in [
            Some("write"),
            Some("flush"),
            Some("rename"),
            Some("barrier"),
            None,
        ] {
            let root = std::env::temp_dir().join(format!(
                "engram-durability-{}-{}",
                std::process::id(),
                failed_step.unwrap_or("success")
            ));
            crate::private_fs::create_dir_all(&root).unwrap();
            let temporary = root.join("temp");
            let destination = root.join("live");
            std::fs::write(&destination, b"old").unwrap();
            let order = RefCell::new(Vec::new());
            let step = |name| {
                order.borrow_mut().push(name);
                if failed_step == Some(name) {
                    Err(io::Error::other(name))
                } else {
                    Ok(())
                }
            };
            let mut committed = false;
            let result = replace_using(
                &temporary,
                &destination,
                |file| {
                    step("write")?;
                    file.write_all(b"new")
                },
                |file| {
                    step("flush")?;
                    flush_writer(file)
                },
                |from, to| {
                    step("rename")?;
                    std::fs::rename(from, to)
                },
                |_| step("barrier"),
            );
            if result.is_ok() {
                committed = true;
            }
            let expected_steps = match failed_step {
                Some("write") => 1,
                Some("flush") => 2,
                Some("rename") => 3,
                _ => 4,
            };
            assert_eq!(
                *order.borrow(),
                ["write", "flush", "rename", "barrier"][..expected_steps]
            );
            let visible = failed_step.is_none() || failed_step == Some("barrier");
            assert_eq!(
                std::fs::read(&destination).unwrap(),
                if visible { b"new" } else { b"old" }
            );
            assert!(!temporary.exists());
            assert_eq!(committed, failed_step.is_none());
            if let Err(error) = result {
                assert_eq!(is_unconfirmed(&error), failed_step == Some("barrier"));
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
