//! Stable identities for file and directory handles on Windows.

use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_ID_INFO, FILE_READ_ATTRIBUTES,
};

/// Return the volume serial and file index of the named filesystem object.
/// Attribute access does not require opening the source for data reads. Like
/// the caller's metadata check, opening a junction or other reparse point
/// identifies the link itself rather than the object it redirects to.
pub fn identity(path: &Path) -> io::Result<(u32, u64)> {
    let file = open_attributes(path)?;
    handle_identity(&file)
}

fn open_attributes(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn handle_identity(file: &File) -> io::Result<(u32, u64)> {
    let mut information = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: the File owns the open handle, and the output is read only after
    // GetFileInformationByHandle reports that it initialized the structure.
    let information = unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) == 0 {
            return Err(io::Error::last_os_error());
        }
        information.assume_init()
    };
    let index = u64::from(information.nFileIndexHigh) << 32 | u64::from(information.nFileIndexLow);
    Ok((information.dwVolumeSerialNumber, index))
}

pub(crate) type FileIdentity = (u64, [u8; 16]);

pub(crate) fn full_identity(path: &Path) -> io::Result<FileIdentity> {
    let file = open_attributes(path)?;
    let mut information = std::mem::MaybeUninit::<FILE_ID_INFO>::uninit();
    // SAFETY: the live File owns the handle. FileIdInfo writes exactly one
    // FILE_ID_INFO to the supplied buffer on success.
    let information = unsafe {
        if GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            information.as_mut_ptr().cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        information.assume_init()
    };
    Ok((
        information.VolumeSerialNumber,
        information.FileId.Identifier,
    ))
}
