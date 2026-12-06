use std::{
    io,
    path::{Path, PathBuf},
};

use super::{refuse_symlinks_beneath, RestoreError};

#[cfg(windows)]
use crate::windows_file::{full_identity, FileIdentity};
#[cfg(windows)]
use std::collections::{BTreeMap, BTreeSet};

/// Directory protection belongs to a single preparation tree, never to a
/// pathname reused by a later restore.
pub(super) struct PreparedDirectories<'a> {
    root: &'a Path,
    #[cfg(windows)]
    paths: BTreeMap<PathBuf, FileIdentity>,
    #[cfg(windows)]
    protected: BTreeSet<FileIdentity>,
}

impl<'a> PreparedDirectories<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            #[cfg(windows)]
            paths: BTreeMap::new(),
            #[cfg(windows)]
            protected: BTreeSet::new(),
        }
    }

    pub(super) fn protect_root(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        return self.ensure_windows_directory(self.root);
        #[cfg(not(windows))]
        set_private_dir(self.root)
    }

    /// Check the whole path on every item: an earlier item can have just
    /// created a link. Only then create or check the item's private parents.
    pub(super) fn item_destination(&mut self, item_path: &str) -> Result<PathBuf, RestoreError> {
        let dest = self.root.join(item_path);
        refuse_symlinks_beneath(self.root, &dest)?;
        if let Some(parent) = dest.parent() {
            #[cfg(windows)]
            {
                self.ensure_windows_directory(self.root)?;
                let relative = parent
                    .strip_prefix(self.root)
                    .expect("parent is in preparation tree");
                let mut path = self.root.to_path_buf();
                for component in relative.components() {
                    path.push(component);
                    self.ensure_windows_directory(&path)?;
                }
            }
            #[cfg(not(windows))]
            {
                crate::private_fs::create_dir_all(parent)?;
                set_private_dir(parent)?;
            }
        }
        Ok(dest)
    }

    #[cfg(windows)]
    fn ensure_windows_directory(&mut self, path: &Path) -> io::Result<()> {
        let replaced = || {
            io::Error::other(format!(
                "{} changed during restore preparation",
                path.display()
            ))
        };
        if let Some(expected) = self.paths.get(path) {
            // A plain directory can replace a cached one without a link ever
            // appearing. Compare an identity from a new no-follow handle.
            return if full_identity(path)? == *expected {
                Ok(())
            } else {
                Err(replaced())
            };
        }
        let identity = match full_identity(path) {
            Ok(identity) => identity,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                crate::private_fs::create_dir(path)?;
                full_identity(path)?
            }
            Err(error) => return Err(error),
        };
        if !self.protected.contains(&identity) {
            set_private_dir(path)?;
            if full_identity(path)? != identity {
                return Err(replaced());
            }
            self.protected.insert(identity);
        }
        self.paths.insert(path.to_path_buf(), identity);
        Ok(())
    }
}

#[cfg(unix)]
pub(super) fn set_private_dir(path: &Path) -> io::Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub(super) fn set_private_dir(path: &Path) -> io::Result<()> {
    crate::private_fs::protect_directory(path)
}
