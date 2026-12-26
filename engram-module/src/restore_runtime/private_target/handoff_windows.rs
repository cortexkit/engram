use super::{Directory, Payload, PrivateTarget, StagingTarget};
use crate::restore_runtime::private_target::windows::Pinned;
use engram_core::windows_file::{
    directory_still_named, handle_full_identity, open_directory_no_follow,
    open_locked_directory_no_follow, owner_dacl_snapshot, remove_open_file, FileIdentity,
};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, RawHandle},
};
use std::path::{Component, Path, PathBuf, Prefix};

const SHARE_READ_WRITE: u32 = 3;
const OPEN_PLAIN_ENTRY: u32 = 0x0200_0000 | 0x0020_0000; // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_TRAVERSE: u32 = 0x20;
const DELETE: u32 = 0x0001_0000;

pub(super) struct Parent {
    path: PathBuf,
    file: File,
    security: Vec<u32>,
    _ancestors: Vec<File>,
}

pub(super) struct Identity {
    file: FileIdentity,
    security: Vec<u32>,
}

impl Parent {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        // Only accept drive-letter paths. Keep each ancestor open without
        // FILE_SHARE_DELETE so a pathname lookup cannot be redirected by a move.
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return Err(unsafe_directory());
        };
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            || parts.next() != Some(Component::RootDir)
        {
            return Err(unsafe_directory());
        }
        let mut current = PathBuf::from(prefix.as_os_str());
        current.push("\\");
        let mut ancestors = Vec::new();
        for part in parts {
            let Component::Normal(name) = part else {
                return Err(unsafe_directory());
            };
            if !name
                .to_str()
                .is_some_and(engram_core::native_paths::windows_component_ok)
            {
                return Err(unsafe_directory());
            }
            ancestors.push(open_locked_directory_no_follow(&current)?);
            current.push(name);
        }
        let file = open_locked_entry(&current, GENERIC_READ | GENERIC_WRITE | FILE_TRAVERSE)?;
        let security = owner_dacl_snapshot(&file)?;
        let parent = Self {
            path: current,
            file,
            security,
            _ancestors: ancestors,
        };
        parent.check()?;
        Ok(parent)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        verify_private(&self.file)?;
        if directory_still_named(&self.file, &self.path)?
            && owner_dacl_snapshot(&self.file)? == self.security
        {
            Ok(())
        } else {
            Err(unsafe_directory())
        }
    }

    pub(super) fn occupied(&self, name: &OsStr) -> io::Result<bool> {
        match std::fs::symlink_metadata(self.path.join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn create_stage(&self, name: &OsStr) -> io::Result<(PrivateTarget, Identity)> {
        let file = cortexkit_lease::create_private_dir_at(&self.file, name)?;
        let captured = (|| {
            let security = owner_dacl_snapshot(&file)?;
            let identity = Identity {
                file: handle_full_identity(&file)?,
                security: security.clone(),
            };
            self.check_child(name, &identity)?;
            Ok((security, identity))
        })();
        match captured {
            Ok((security, identity)) => Ok((
                PrivateTarget(Pinned {
                    file,
                    path: self.path.join(name),
                    security,
                }),
                identity,
            )),
            Err(error) => {
                let _ = remove_open_file(file);
                Err(error)
            }
        }
    }

    pub(super) fn check_child(&self, name: &OsStr, identity: &Identity) -> io::Result<()> {
        let current = open_directory_no_follow(&self.path.join(name))?;
        verify_private(&current)?;
        if handle_full_identity(&current)? == identity.file
            && owner_dacl_snapshot(&current)? == identity.security
        {
            Ok(())
        } else {
            Err(unsafe_directory())
        }
    }

    pub(super) fn is_same_child(&self, name: &OsStr, identity: &Identity) -> bool {
        open_directory_no_follow(&self.path.join(name))
            .and_then(|file| handle_full_identity(&file))
            .is_ok_and(|id| id == identity.file)
    }

    pub(super) fn remove_stage(&self, name: &OsStr, identity: &Identity, stage: &PrivateTarget) {
        if self.is_same_child(name, identity) {
            if let Ok(handle) = stage.0.file.try_clone() {
                let _ = remove_open_file(handle);
            }
        }
    }

    pub(super) fn rename_exclusive(
        &self,
        _: &OsStr,
        dest: &OsStr,
        stage: &PrivateTarget,
    ) -> io::Result<()> {
        rename_no_replace(&stage.0.file, &self.file, dest)
    }

    pub(super) fn flush(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

pub(super) fn create_descriptor(
    root: &PrivateTarget,
    name: &OsStr,
    created: &mut Option<File>,
) -> io::Result<File> {
    let file = cortexkit_lease::create_private_file_at(&root.0.file, name)?;
    created.insert(file).try_clone()
}

pub(super) fn flush_stage(root: &PrivateTarget) -> io::Result<()> {
    root.0.file.sync_all()
}

pub(super) fn check_contents(stage: &StagingTarget) -> io::Result<()> {
    stage.receipt.check_contents(&stage.root.0.file)
}

pub(super) fn rollback(stage: &mut StagingTarget) {
    stage.receipt.rollback();
}

pub(super) fn close(stage: &mut StagingTarget) -> io::Result<ClosedReceipt> {
    let receipt = ClosedReceipt::capture(&stage.receipt)?;
    // Windows refuses to rename directories containing open descendants.
    // Keep only the directory handle used as the rename source itself.
    stage.receipt = Directory::default();
    Ok(receipt)
}

pub(super) fn rollback_closed(root: &PrivateTarget, receipt: ClosedReceipt) {
    receipt.remove(&root.0.path);
}

pub(super) struct ClosedReceipt(Vec<ClosedChild>);

struct ClosedChild {
    name: OsString,
    id: FileIdentity,
    children: Option<ClosedReceipt>,
}

impl ClosedReceipt {
    fn capture(dir: &Directory) -> io::Result<Self> {
        let mut children = Vec::new();
        for (name, node) in &dir.0 {
            let file = node.created.as_ref().ok_or_else(unsafe_directory)?;
            children.push(ClosedChild {
                name: name.clone(),
                id: handle_full_identity(file)?,
                children: match &node.payload {
                    Payload::Directory(dir) => Some(Self::capture(dir)?),
                    _ => None,
                },
            });
        }
        Ok(Self(children))
    }

    fn remove(self, parent: &Path) {
        for child in self.0 {
            let path = parent.join(child.name);
            let Ok(file) = open_locked_entry(&path, DELETE | GENERIC_READ) else {
                continue;
            };
            if handle_full_identity(&file).ok() != Some(child.id) {
                continue;
            }
            if let Some(children) = child.children {
                children.remove(&path);
            }
            let _ = remove_open_file(file);
        }
    }
}

fn open_locked_entry(path: &Path, access: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(access)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(OPEN_PLAIN_ENTRY)
        .open(path)?;
    if engram_core::native_paths::is_link(&file.metadata()?) {
        return Err(unsafe_directory());
    }
    Ok(file)
}

fn unsafe_directory() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn verify_private(file: &File) -> io::Result<()> {
    cortexkit_lease::verify_private_handle(file).map_err(|_| unsafe_directory())
}

#[repr(C)]
struct FileRenameInfo {
    replace_if_exists: u32,
    root_directory: RawHandle,
    file_name_length: u32,
    file_name: [u16; 256],
}

#[link(name = "kernel32")]
extern "system" {
    fn SetFileInformationByHandle(
        handle: RawHandle,
        class: i32,
        info: *const c_void,
        len: u32,
    ) -> i32;
}

fn rename_no_replace(source: &File, parent: &File, dest: &OsStr) -> io::Result<()> {
    let name: Vec<_> = dest.encode_wide().collect();
    let mut info = FileRenameInfo {
        replace_if_exists: 0,
        root_directory: parent.as_raw_handle(),
        file_name_length: (name.len() * 2) as u32,
        file_name: [0; 256],
    };
    let capacity = info.file_name.len();
    if name.len() >= capacity {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    info.file_name[..name.len()].copy_from_slice(&name);
    const FILE_RENAME_INFO_CLASS: i32 = 3;
    // SAFETY: the live handles and the repr(C) buffer match FileRenameInfo.
    // The target is a single validated name relative to the pinned parent.
    let ok = unsafe {
        SetFileInformationByHandle(
            source.as_raw_handle(),
            FILE_RENAME_INFO_CLASS,
            (&raw const info).cast(),
            std::mem::size_of::<FileRenameInfo>() as u32,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
