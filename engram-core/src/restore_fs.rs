//! Restore operations preserve Windows read-only state across moves and failures.

use std::{fs, io, path::Path};

// Everything else is std::fs unchanged; only `rename` below is replaced, so a
// restore's moves of live, undo and temporary trees keep Windows read-only state.
pub(crate) use std::fs::*;

pub(crate) fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    let from = from.as_ref();
    let to = to.as_ref();
    #[cfg(test)]
    fault("rename", from, Some(to))?;
    #[cfg(windows)]
    {
        let permissions = clear_readonly(from)?;
        let result = fs::rename(from, to);
        if let Some(permissions) = permissions {
            fs::set_permissions(if result.is_ok() { to } else { from }, permissions)?;
        }
        result
    }
    #[cfg(not(windows))]
    fs::rename(from, to)
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    fault("remove", path, None)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path)?;
        // Reparse points are removed as links, never traversed or chmodded.
        if crate::native_paths::is_link(&metadata) {
            // Directory links need RemoveDirectory even when FileType is a link.
            return if metadata.file_attributes() & 0x10 != 0 {
                fs::remove_dir(path)
            } else {
                fs::remove_file(path)
            };
        }
        let permissions = clear_readonly(path)?;
        let result = (|| {
            if metadata.is_dir() {
                for child in fs::read_dir(path)? {
                    remove(&child?.path())?;
                }
                fs::remove_dir(path)
            } else {
                #[cfg(test)]
                BEFORE_REMOVE.with(|observer| {
                    if let Some(observer) = observer.borrow_mut().as_mut() {
                        observer(path);
                    }
                });
                fs::remove_file(path)
            }
        })();
        if result.is_err() {
            if let Some(permissions) = permissions {
                fs::set_permissions(path, permissions)?;
            }
        }
        result
    }
    #[cfg(not(windows))]
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// Delete an owned retirement tree, making directories traversable and writable
/// without following links. Live targets must use `remove` instead.
pub(crate) fn retire(path: &Path) -> io::Result<()> {
    #[cfg(not(unix))]
    return remove(path);
    #[cfg(unix)]
    {
        use rustix::fs::{open, Mode};

        #[cfg(test)]
        fault("remove", path, None)?;
        let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let parent = open(
            parent.unwrap_or_else(|| Path::new(".")),
            directory_flags(),
            Mode::empty(),
        )?;
        retire_at(&parent, name)
    }
}

/// A cross-parent rename may need to update `..` in the moved directory.
/// Only call this after proving the tree is disposable; never on live data.
pub(crate) fn make_retiring_root_movable(path: &Path) -> io::Result<()> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    if fs::symlink_metadata(path)?.is_dir() {
        use rustix::fs::{open, Mode};
        let dir = open(path, directory_flags(), Mode::empty())?;
        add_directory_access(&dir, Mode::WUSR)?;
    }
    Ok(())
}

#[cfg(unix)]
fn directory_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[cfg(unix)]
fn add_directory_access(dir: impl rustix::fd::AsFd, access: rustix::fs::Mode) -> io::Result<()> {
    use rustix::fs::{fchmod, fstat, Mode};
    let mode = Mode::from_bits_truncate(fstat(&dir)?.st_mode);
    if !mode.contains(access) {
        fchmod(dir, mode | access)?;
    }
    Ok(())
}

#[cfg(unix)]
fn retire_at(parent: impl rustix::fd::AsFd, name: impl rustix::path::Arg + Copy) -> io::Result<()> {
    use rustix::fs::{openat, statat, unlinkat, AtFlags, Dir, FileType, Mode};

    let stat = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Ok(unlinkat(parent, name, AtFlags::empty())?);
    }

    let dir = openat(&parent, name, directory_flags(), Mode::empty())?;
    add_directory_access(&dir, Mode::RWXU)?;
    // Each lookup is relative to an open directory, so replacing an ancestor
    // with a link cannot redirect traversal or permission changes.
    for child in Dir::read_from(&dir)? {
        let child = child?;
        let name = child.file_name();
        if !matches!(name.to_bytes(), b"." | b"..") {
            retire_at(&dir, name)?;
        }
    }
    Ok(unlinkat(parent, name, AtFlags::REMOVEDIR)?)
}

#[cfg(test)]
type Fault = Box<dyn FnMut(&str, &Path, Option<&Path>) -> io::Result<()>>;

#[cfg(test)]
std::thread_local! {
    static FAULT: std::cell::RefCell<Option<Fault>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn fault(operation: &str, path: &Path, destination: Option<&Path>) -> io::Result<()> {
    FAULT.with(|slot| match slot.borrow_mut().as_mut() {
        Some(hook) => hook(operation, path, destination),
        None => Ok(()),
    })
}

#[cfg(test)]
pub(crate) fn set_fault(hook: Option<Fault>) {
    FAULT.with(|slot| *slot.borrow_mut() = hook);
}

/// Partial-file cleanup must not widen into recursive deletion if the path was
/// replaced by a directory while materialization was in progress.
pub(crate) fn remove_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let permissions = clear_readonly(path)?;
        let result = fs::remove_file(path);
        if result.is_err() {
            if let Some(permissions) = permissions {
                fs::set_permissions(path, permissions)?;
            }
        }
        result
    }
    #[cfg(not(windows))]
    fs::remove_file(path)
}

#[cfg(windows)]
fn clear_readonly(path: &Path) -> io::Result<Option<fs::Permissions>> {
    let metadata = fs::symlink_metadata(path)?;
    let permissions = metadata.permissions();
    if !crate::native_paths::is_link(&metadata) && permissions.readonly() {
        set_readonly(path, false)?;
        Ok(Some(permissions))
    } else {
        Ok(None)
    }
}

/// Non-Unix hosts expose a read-only attribute rather than Unix permission bits.
#[cfg(not(unix))]
pub(crate) fn set_readonly(path: &Path, readonly: bool) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(readonly);
    fs::set_permissions(path, permissions)
}

// Observe the attribute before std deletion, which can independently remove a
// read-only file on recent Windows Rust runtimes.
#[cfg(all(test, windows))]
type RemoveObserver = Box<dyn FnMut(&Path)>;

#[cfg(all(test, windows))]
std::thread_local! {
    static BEFORE_REMOVE: std::cell::RefCell<Option<RemoveObserver>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, windows))]
pub(crate) fn set_remove_observer(observer: Option<RemoveObserver>) {
    BEFORE_REMOVE.with(|slot| *slot.borrow_mut() = observer);
}
