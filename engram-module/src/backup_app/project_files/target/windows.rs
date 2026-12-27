use super::{fingerprint, Local};
use engram_core::native_paths::is_link;
use engram_core::windows_file::{
    directory_still_named, open_file_no_follow, open_locked_directory_no_follow,
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

pub(in super::super) struct Root {
    path: PathBuf,
    file: File,
}

pub(in super::super) struct Directory {
    path: PathBuf,
    guards: Vec<File>,
}

impl Root {
    pub(in super::super) fn path(&self) -> &Path {
        &self.path
    }

    pub(in super::super) fn open(path: &Path) -> io::Result<Self> {
        let file = open_locked_directory_no_follow(path)?;
        Ok(Self {
            path: path.into(),
            file,
        })
    }

    pub(in super::super) fn parent(
        &self,
        parent: &Path,
        create: bool,
    ) -> io::Result<Option<Directory>> {
        let mut path = self.path.clone();
        let mut guards = vec![self.file.try_clone()?];
        // Each opened directory is held without delete sharing. A subsequent
        // path operation cannot traverse a substitute junction at its name.
        for component in parent {
            path.push(component);
            match open_locked_directory_no_follow(&path) {
                Ok(directory) => guards.push(directory),
                Err(error) if error.kind() == io::ErrorKind::NotFound && !create => {
                    return Ok(None)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    match fs::create_dir(&path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error),
                    }
                    guards.push(open_locked_directory_no_follow(&path)?);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Some(Directory { path, guards }))
    }

    pub(in super::super) fn still_named(
        &self,
        _parent: &Path,
        dir: &Directory,
    ) -> io::Result<bool> {
        Ok(directory_still_named(&self.file, &self.path)?
            && directory_still_named(dir.guards.last().expect("root guard"), &dir.path)?)
    }
}

fn set_read_only(path: &Path, read_only: bool) -> io::Result<()> {
    let mut permissions = fs::symlink_metadata(path)?.permissions();
    permissions.set_readonly(read_only);
    fs::set_permissions(path, permissions)
}

impl Directory {
    pub(in super::super) fn read(&self, name: &str) -> io::Result<Local> {
        let path = self.path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() || is_link(&metadata) => return Ok(Local::Other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Local::Missing),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        match open_file_no_follow(&path) {
            Ok(file) => fingerprint(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Local::Missing),
            Err(error) => Err(error),
        }
    }

    /// A name that is too long can't exist.
    pub(super) fn exists(&self, name: &str) -> io::Result<bool> {
        match fs::symlink_metadata(self.path.join(name)) {
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path.join(name))
    }

    /// Windows refuses to replace a file marked read-only, so the mark is
    /// taken off for the replacement. The new file gets it before it takes the
    /// name, and the old one gets it back if it stays.
    pub(super) fn rename(&self, temp: &str, name: &str) -> io::Result<()> {
        let (temp, target) = (self.path.join(temp), self.path.join(name));
        let read_only = match fs::symlink_metadata(&target) {
            Ok(metadata) => metadata.is_file() && metadata.permissions().readonly(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if !read_only {
            return fs::rename(&temp, &target);
        }
        let replaced = set_read_only(&temp, true)
            .and_then(|()| set_read_only(&target, false))
            .and_then(|()| fs::rename(&temp, &target));
        if replaced.is_err() {
            // A read-only temporary file couldn't be deleted either.
            let _ = set_read_only(&temp, false);
            if let Err(error) = set_read_only(&target, true) {
                tracing::warn!(
                    path = %target.display(),
                    error = %error,
                    "could not make a project file read-only again"
                );
            }
        }
        replaced
    }

    pub(super) fn remove(&self, name: &str) -> io::Result<()> {
        fs::remove_file(self.path.join(name))
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        // The file is flushed before rename; Windows does not flush directories.
        Ok(())
    }
}
