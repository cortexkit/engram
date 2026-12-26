use super::{Directory, PrivateTarget, StagingTarget};
use crate::restore_runtime::private_target::{
    check_root, create_output_file, same_inode, stat_child, DIRECTORY, PRIVATE_DIR,
};
use rustix::fs::{self, AtFlags, FileType, Mode, RenameFlags, Stat, CWD};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

pub(super) struct Parent {
    path: PathBuf,
    fd: OwnedFd,
    identity: Stat,
}

impl Parent {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let fd = open_absolute(path)?;
        check_root(&fd, geteuid().as_raw()).map_err(|_| unsafe_directory())?;
        check_extended_acl(&fd)?;
        let identity = fs::fstat(&fd)?;
        Ok(Self {
            path: path.into(),
            fd,
            identity,
        })
    }

    pub(super) fn check(&self) -> io::Result<()> {
        let fd = open_absolute(&self.path)?;
        let current = fs::fstat(&fd)?;
        if same_inode(&self.identity, &current) && private_directory(&current) {
            check_extended_acl(&fd)
        } else {
            Err(unsafe_directory())
        }
    }

    pub(super) fn occupied(&self, name: &OsStr) -> io::Result<bool> {
        match stat_child(&self.fd, name) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn create_stage(&self, name: &OsStr) -> io::Result<(PrivateTarget, Stat)> {
        fs::mkdirat(&self.fd, name, PRIVATE_DIR)?;
        let target = PrivateTarget(fs::openat(&self.fd, name, DIRECTORY, Mode::empty())?);
        let identity = fs::fstat(&target.0)?;
        if let Err(error) = self.check_child(name, &identity) {
            self.remove_stage(name, &identity, &target);
            return Err(error);
        }
        Ok((target, identity))
    }

    pub(super) fn check_child(&self, name: &OsStr, identity: &Stat) -> io::Result<()> {
        let actual = stat_child(&self.fd, name)?;
        if same_inode(identity, &actual) && private_directory(&actual) {
            #[cfg(target_os = "macos")]
            {
                let fd = super::super::open_child(&self.fd, name, identity)
                    .ok_or_else(unsafe_directory)?;
                check_extended_acl(&fd)?;
            }
            Ok(())
        } else {
            Err(unsafe_directory())
        }
    }

    pub(super) fn is_same_child(&self, name: &OsStr, identity: &Stat) -> bool {
        stat_child(&self.fd, name).is_ok_and(|actual| same_inode(identity, &actual))
    }

    pub(super) fn remove_stage(&self, name: &OsStr, identity: &Stat, _: &PrivateTarget) {
        if self.is_same_child(name, identity) {
            let _ = fs::unlinkat(&self.fd, name, AtFlags::REMOVEDIR);
        }
    }

    pub(super) fn rename_exclusive(
        &self,
        source: &OsStr,
        dest: &OsStr,
        _: &PrivateTarget,
    ) -> io::Result<()> {
        // rustix maps NOREPLACE to renameat2 on Linux and RENAME_EXCL on macOS.
        fs::renameat_with(&self.fd, source, &self.fd, dest, RenameFlags::NOREPLACE)?;
        Ok(())
    }

    pub(super) fn flush(&self) -> io::Result<()> {
        Ok(fs::fsync(&self.fd)?)
    }
}

pub(super) fn create_descriptor(
    root: &PrivateTarget,
    name: &OsStr,
    created: &mut Option<Stat>,
) -> io::Result<File> {
    create_output_file(&root.0, name, created).map_err(|_| io::ErrorKind::Other.into())
}

pub(super) fn flush_stage(root: &PrivateTarget) -> io::Result<()> {
    Ok(fs::fsync(&root.0)?)
}

pub(super) fn check_contents(stage: &StagingTarget) -> io::Result<()> {
    stage
        .receipt
        .check_contents(&stage.root.0)
        .map_err(|_| unsafe_directory())
}

pub(super) fn close(stage: &mut StagingTarget) -> io::Result<Directory> {
    // The receipt contains inode identities, not open descendants. An open
    // directory fd does not obstruct a rename on Unix.
    Ok(std::mem::take(&mut stage.receipt))
}

pub(super) fn rollback_closed(root: &PrivateTarget, receipt: Directory) {
    receipt.rollback(&root.0);
}

pub(super) fn rollback(stage: &mut StagingTarget) {
    stage.receipt.rollback(&stage.root.0);
}

fn private_directory(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == geteuid().as_raw()
        && stat.st_nlink > 0
        && Mode::from_raw_mode(stat.st_mode) == PRIVATE_DIR
}

fn unsafe_directory() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn open_absolute(path: &Path) -> io::Result<OwnedFd> {
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(unsafe_directory());
    }
    let mut fd = fs::openat(CWD, "/", DIRECTORY, Mode::empty())?;
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(unsafe_directory());
        };
        fd = fs::openat(fd, name, DIRECTORY, Mode::empty())?;
    }
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn check_extended_acl(_: &OwnedFd) -> io::Result<()> {
    // On Linux the group mode bits include the POSIX ACL's effective mask.
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_extended_acl(fd: &OwnedFd) -> io::Result<()> {
    use std::{ffi::c_void, os::fd::AsRawFd};

    extern "C" {
        fn acl_get_fd_np(fd: i32, acl_type: u32) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> i32;
    }
    const ACL_TYPE_EXTENDED: u32 = 0x100;
    // Darwin ACL grants are independent of the POSIX mode. Refuse an
    // extended ACL rather than trying to interpret its grants or inheritance.
    // SAFETY: fd is live; a non-null result is released exactly once.
    unsafe {
        let acl = acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED);
        if !acl.is_null() {
            acl_free(acl);
            return Err(unsafe_directory());
        }
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}
