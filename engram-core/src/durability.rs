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
    #[cfg(test)]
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

#[cfg(test)]
type TestBarrier = Box<dyn FnMut(&Path) -> io::Result<()>>;

#[cfg(test)]
std::thread_local! {
    static TEST_BARRIER: std::cell::RefCell<Option<TestBarrier>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_barrier(barrier: Option<TestBarrier>) {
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
