use super::{fingerprint, Local};
use crate::restore_runtime::private_target::DIRECTORY;
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, CWD},
    io::Errno,
};
use std::{
    fs::File,
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

pub(in super::super) struct Root {
    path: PathBuf,
    fd: OwnedFd,
}

pub(in super::super) struct Directory(OwnedFd);

impl Root {
    pub(in super::super) fn path(&self) -> &Path {
        &self.path
    }

    pub(in super::super) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.into(),
            fd: fs::openat(CWD, path, DIRECTORY, Mode::empty())?,
        })
    }

    pub(in super::super) fn parent(
        &self,
        parent: &Path,
        create: bool,
    ) -> io::Result<Option<Directory>> {
        let mut dir = self.fd.try_clone()?;
        for component in parent {
            let open = || fs::openat(&dir, component, DIRECTORY, Mode::empty());
            dir = match open() {
                Ok(child) => child,
                Err(Errno::NOENT) if !create => return Ok(None),
                Err(Errno::NOENT) => {
                    let created =
                        match fs::mkdirat(&dir, component, Mode::from_bits_truncate(0o700)) {
                            Ok(()) => true,
                            // Someone else just made it, so it keeps their permissions.
                            Err(Errno::EXIST) => false,
                            Err(error) => return Err(error.into()),
                        };
                    let child = open()?;
                    if created {
                        let mode = engram_core::restore::new_directory_mode();
                        fs::fchmod(&child, Mode::from_bits_truncate(mode as _))?;
                        fs::fsync(&dir)?;
                    }
                    child
                }
                Err(error) => return Err(error.into()),
            };
        }
        Ok(Some(Directory(dir)))
    }

    pub(in super::super) fn still_named(&self, parent: &Path, dir: &Directory) -> io::Result<bool> {
        let now = Self::open(&self.path)?;
        if !same_directory(&self.fd, &now.fd)? {
            return Ok(false);
        }
        match now.parent(parent, false)? {
            Some(now) => same_directory(&now.0, &dir.0),
            None => Ok(false),
        }
    }
}

fn same_directory(first: &OwnedFd, second: &OwnedFd) -> io::Result<bool> {
    let first = fs::fstat(first)?;
    let second = fs::fstat(second)?;
    Ok(first.st_dev == second.st_dev && first.st_ino == second.st_ino)
}

/// macOS and Linux give file modes different integer types.
fn widen(mode: impl Into<u32>) -> u32 {
    mode.into()
}

impl Directory {
    pub(in super::super) fn read(&self, name: &str) -> io::Result<Local> {
        match fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
                return Ok(Local::Other)
            }
            Err(Errno::NOENT) => return Ok(Local::Missing),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        // The metadata probe avoids opening special files; no-follow and
        // nonblocking also cover a replacement between stat and open.
        match fs::openat(
            &self.0,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => fingerprint(File::from(file)),
            Err(Errno::NOENT) => Ok(Local::Missing),
            Err(Errno::LOOP) => Ok(Local::Other),
            Err(error) => Err(error.into()),
        }
    }

    /// The permission bits of the entry called `name`, or `None` if there is none.
    pub(super) fn mode(&self, name: &str) -> io::Result<Option<u32>> {
        match fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(widen(stat.st_mode) & 0o777)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// A name that is too long can't exist.
    pub(super) fn exists(&self, name: &str) -> io::Result<bool> {
        match fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT | Errno::NAMETOOLONG) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
        Ok(File::from(fs::openat(
            &self.0,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?))
    }

    pub(super) fn rename(&self, temp: &str, name: &str) -> io::Result<()> {
        Ok(fs::renameat(&self.0, temp, &self.0, name)?)
    }

    pub(super) fn remove(&self, name: &str) -> io::Result<()> {
        Ok(fs::unlinkat(&self.0, name, AtFlags::empty())?)
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        Ok(fs::fsync(&self.0)?)
    }
}
