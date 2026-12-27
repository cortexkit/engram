use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

use super::super::{CaptureSkipCause, Journal, StageError};

const PLAIN_FILE_MAX: u64 = 2 * 1024 * 1024 * 1024;

pub(super) fn exceeds_plain_file_limit(size: u64) -> bool {
    #[cfg(test)]
    let limit = TEST_PLAIN_FILE_MAX.get();
    #[cfg(not(test))]
    let limit = PLAIN_FILE_MAX;
    size > limit
}

#[cfg(test)]
thread_local! {
    static TEST_PLAIN_FILE_MAX: std::cell::Cell<u64> = const { std::cell::Cell::new(PLAIN_FILE_MAX) };
}

#[cfg(test)]
#[path = "staging_source_tests.rs"]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum Kind {
    File,
    Directory,
    Link,
    Other,
}

impl Kind {
    fn from_metadata(metadata: &Metadata) -> Self {
        if crate::native_paths::is_link(metadata) {
            Self::Link
        } else if metadata.is_file() {
            Self::File
        } else if metadata.is_dir() {
            Self::Directory
        } else {
            Self::Other
        }
    }
}

fn bad_component() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "path is not beneath the capture base",
    )
}

/// A filetree only opens components beneath its trusted base, never a joined
/// pathname that can be redirected by a replaced descendant directory.
pub(in super::super) struct FiletreeSource<'a> {
    base: &'a Path,
    #[cfg(unix)]
    anchor: platform::Directory,
    pub(in super::super) refused: Vec<PathBuf>,
    oversized: Vec<(String, u64)>,
    /// Files left out because this account can't read them. `None` makes such
    /// a file a fault of the whole entry.
    unreadable: Option<Vec<PathBuf>>,
    takes_what_fits: bool,
    pub(in super::super) approved_digest: Option<[u8; 32]>,
    /// Item paths of files that were left out because the backup has no room for
    /// them.
    pub(in super::super) without_room: Vec<String>,
    pub(in super::super) disk_room: Option<&'a dyn Fn() -> u64>,
    pub(in super::super) without_disk_room: Vec<String>,
}

impl<'a> FiletreeSource<'a> {
    pub(in super::super) fn open(base: &'a Path) -> io::Result<Self> {
        if base.as_os_str().is_empty() {
            return Err(bad_component());
        }
        Ok(Self {
            base,
            #[cfg(unix)]
            anchor: platform::Directory::open_base(base)?,
            refused: Vec::new(),
            oversized: Vec::new(),
            unreadable: None,
            takes_what_fits: false,
            approved_digest: None,
            without_room: Vec::new(),
            disk_room: None,
            without_disk_room: Vec::new(),
        })
    }

    /// Leave out single files that can't be read and keep the rest. For folders
    /// a person fills, where one file of another program or another account is
    /// no reason to lose the others. A module's data is one piece instead: half
    /// of it is no backup.
    pub(in super::super) fn skipping_unreadable(mut self, skip: bool) -> Self {
        self.unreadable = skip.then(Vec::new);
        self
    }

    /// Leave out the largest files if the folder doesn't fit into the backup, and
    /// don't refuse it as a whole.
    pub(in super::super) fn taking_what_fits(mut self, takes: bool) -> Self {
        self.takes_what_fits = takes;
        self
    }

    pub(in super::super) fn takes_what_fits(&self) -> bool {
        self.takes_what_fits
    }

    pub(in super::super) fn check_digest(
        &self,
        path: &Path,
        digest: &[u8; 32],
    ) -> Result<(), StageError> {
        if self
            .approved_digest
            .as_ref()
            .is_some_and(|approved| approved != digest)
        {
            return Err(StageError::FiletreeSourceIo {
                path: path.into(),
                error: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the list changed after it was read to select files",
                ),
            });
        }
        Ok(())
    }

    pub(super) fn skips_unreadable(&self) -> bool {
        self.unreadable.is_some()
    }

    /// `None` when reading `path` failed and only that file is left out.
    pub(in super::super) fn readable<T>(
        &mut self,
        path: &Path,
        read: Result<T, StageError>,
    ) -> Result<Option<T>, StageError> {
        match (&mut self.unreadable, read) {
            (Some(unreadable), Err(error @ StageError::FiletreeSourceIo { .. }))
                if error.is_source_fault() =>
            {
                unreadable.push(path.to_path_buf());
                Ok(None)
            }
            (_, read) => read.map(Some),
        }
    }

    pub(in super::super) fn take_unreadable(&mut self) -> Vec<PathBuf> {
        self.unreadable
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    fn with_parent<T>(
        &self,
        path: &Path,
        action: impl FnOnce(&platform::Directory, &OsStr) -> io::Result<T>,
    ) -> io::Result<T> {
        let relative = path.strip_prefix(self.base).map_err(|_| bad_component())?;
        let parent = relative.parent().ok_or_else(bad_component)?;
        let name = relative.file_name().ok_or_else(bad_component)?;
        #[cfg(unix)]
        let anchor = &self.anchor;
        #[cfg(windows)]
        let anchor = &platform::Directory::open_base(self.base)?;

        // Windows opens by name, so none of the checked parents may be
        // renamed or replaced while a child operation is using that name.
        let mut parents = Vec::new();
        for component in parent.components() {
            let Component::Normal(component) = component else {
                return Err(bad_component());
            };
            let directory = parents.last().unwrap_or(anchor).open_child_dir(component)?;
            parents.push(directory);
        }
        action(parents.last().unwrap_or(anchor), name)
    }

    pub(in super::super) fn kind(&self, path: &Path) -> io::Result<Kind> {
        if path == self.base {
            // Recheck the named root, not just the pinned handle: capture
            // calls this again to detect when the folder has been replaced.
            return std::fs::symlink_metadata(path).map(|meta| Kind::from_metadata(&meta));
        }
        self.with_parent(path, platform::Directory::child_kind)
    }

    pub(super) fn visit_dir(
        &self,
        path: &Path,
        visit: impl FnMut(&OsStr, &platform::Directory) -> io::Result<()>,
    ) -> io::Result<()> {
        if path == self.base {
            #[cfg(unix)]
            let anchor = &self.anchor;
            #[cfg(windows)]
            let anchor = &platform::Directory::open_base(self.base)?;
            return anchor.visit(visit);
        }
        self.with_parent(path, |parent, name| {
            parent.open_child_dir(name)?.visit(visit)
        })
    }

    pub(in super::super) fn open_regular(
        &mut self,
        path: &Path,
        item_path: &str,
    ) -> Result<Option<(io::Take<File>, Metadata)>, StageError> {
        use io::Read as _;
        let result = self.with_parent(path, |parent, name| {
            let handle = parent.open_child_file(name)?;
            let metadata = handle.metadata()?;
            Ok((Kind::from_metadata(&metadata) == Kind::File).then_some((handle, metadata)))
        });
        match result {
            Ok(Some((file, metadata))) => {
                let size = metadata.len();
                if exceeds_plain_file_limit(size) {
                    self.oversized.push((item_path.to_owned(), size));
                    return Ok(None);
                }
                // Limit both the packing probe and chunking to the size we
                // accepted, even if a writer appends to this same file.
                Ok(Some((file.take(size), metadata)))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Ok(None) => {
                self.refused.push(path.to_path_buf());
                Ok(None)
            }
            Err(error) if refused_open(&error) => {
                self.refused.push(path.to_path_buf());
                Ok(None)
            }
            Err(error) => Err(StageError::Io(error).at_source(path)),
        }
    }

    pub(in super::super) fn read_for_sealing(
        &mut self,
        path: &Path,
        item_path: &str,
    ) -> Result<SealRead, StageError> {
        match self.open_regular(path, item_path)? {
            Some((handle, _)) => read_open_file(handle, path),
            None => Ok(SealRead::Skipped),
        }
    }

    pub(in super::super) fn skipped_oversized_file(&self) -> bool {
        !self.oversized.is_empty()
    }

    pub(in super::super) fn report_oversized_files(self, journal: &mut Journal, entry_id: &str) {
        for (path, size) in self.oversized {
            let gb = size as f64 / 1e9;
            journal.record_skip(
                entry_id.to_owned(),
                CaptureSkipCause::PlainFileOverLimit,
                format!("{path} ({gb:.1} GB; {size} bytes)"),
            );
        }
    }
}

/// One file as the sealing pass read it.
pub(in super::super) enum SealRead {
    Skipped,
    Small(Vec<u8>),
    /// The prefix followed by the remaining bytes from the same open handle.
    Large(Vec<u8>, io::Take<File>),
}

/// A checked regular file needs just one byte of lookahead to decide whether
/// to pack its contents or continue reading that same handle as a stream.
pub(in super::super) fn read_open_file(
    mut handle: io::Take<File>,
    path: &Path,
) -> Result<SealRead, StageError> {
    use std::io::Read as _;
    let mut prefix = Vec::new();
    (&mut handle)
        .take(crate::filetree_pack::PACK_MEMBER_MAX + 1)
        .read_to_end(&mut prefix)
        .map_err(|error| StageError::Io(error).at_source(path))?;
    if prefix.len() as u64 > crate::filetree_pack::PACK_MEMBER_MAX {
        Ok(SealRead::Large(prefix, handle))
    } else {
        Ok(SealRead::Small(prefix))
    }
}

/// Whether the path turned into a link or a special file. Such a path is left
/// out for good; every other error means that its data is there but can't be read.
pub(super) fn refused_open(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotADirectory || platform::refused_open(error)
}

/// Whether another program has the path open for writing and lets nobody else
/// read it meanwhile, which only Windows allows.
pub(super) fn in_use(error: &io::Error) -> bool {
    #[cfg(windows)]
    let code = Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32);
    #[cfg(not(windows))]
    let code: Option<i32> = None;
    code.is_some() && error.raw_os_error() == code
}

#[cfg(unix)]
mod platform {
    use super::*;
    use rustix::fs::{open, openat, statat, AtFlags, Dir, FileType, Mode, OFlags};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    pub(in super::super) struct Directory(OwnedFd);

    impl Directory {
        pub(super) fn open_base(path: &Path) -> io::Result<Self> {
            Ok(Self(open(path, DIRECTORY, Mode::empty())?))
        }

        pub(super) fn open_child_dir(&self, name: &OsStr) -> io::Result<Self> {
            Ok(Self(openat(&self.0, name, DIRECTORY, Mode::empty())?))
        }

        pub(in super::super) fn child_kind(&self, name: &OsStr) -> io::Result<Kind> {
            let metadata = statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)?;
            Ok(match FileType::from_raw_mode(metadata.st_mode) {
                FileType::RegularFile => Kind::File,
                FileType::Directory => Kind::Directory,
                FileType::Symlink => Kind::Link,
                _ => Kind::Other,
            })
        }

        pub(super) fn visit(
            &self,
            mut visit: impl FnMut(&OsStr, &Self) -> io::Result<()>,
        ) -> io::Result<()> {
            for entry in Dir::read_from(&self.0)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if name != b"." && name != b".." {
                    visit(OsStr::from_bytes(name), self)?;
                }
            }
            Ok(())
        }

        pub(super) fn open_child_file(&self, name: &OsStr) -> io::Result<File> {
            // A regular file can have become a FIFO since enumeration. Open
            // nonblocking, then let the caller check the open descriptor.
            Ok(File::from(openat(
                &self.0,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?))
        }
    }

    pub(super) fn refused_open(error: &io::Error) -> bool {
        error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    pub(in super::super) struct Directory {
        path: PathBuf,
        _pin: File,
    }

    impl Directory {
        pub(super) fn open_base(path: &Path) -> io::Result<Self> {
            let pin = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                // Deny delete sharing so path lookups stay beneath this directory.
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            if Kind::from_metadata(&pin.metadata()?) != Kind::Directory {
                return Err(io::ErrorKind::NotADirectory.into());
            }
            Ok(Self {
                path: path.to_path_buf(),
                _pin: pin,
            })
        }

        pub(super) fn open_child_dir(&self, name: &OsStr) -> io::Result<Self> {
            Self::open_base(&self.path.join(name))
        }

        pub(in super::super) fn child_kind(&self, name: &OsStr) -> io::Result<Kind> {
            Ok(Kind::from_metadata(&fs::symlink_metadata(
                self.path.join(name),
            )?))
        }

        pub(super) fn visit(
            &self,
            mut visit: impl FnMut(&OsStr, &Self) -> io::Result<()>,
        ) -> io::Result<()> {
            for entry in fs::read_dir(&self.path)? {
                visit(&entry?.file_name(), self)?;
            }
            Ok(())
        }

        pub(super) fn open_child_file(&self, name: &OsStr) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path.join(name))
        }
    }

    /// Windows opens the link itself here, so a link shows in the kind of the
    /// open handle and never as an error.
    pub(super) fn refused_open(_: &io::Error) -> bool {
        false
    }
}
