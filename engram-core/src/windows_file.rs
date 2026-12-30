//! Identity, security snapshots, and filesystem operations on Windows handles.

use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES,
};
use windows_sys::Win32::Security::{
    GetKernelObjectSecurity, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileDispositionInfo, FileDispositionInfoEx, FileIdExtdDirectoryInfo,
    FileIdExtdDirectoryRestartInfo, FileIdInfo, FileRenameInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_ID_EXTD_DIR_INFO, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_TRAVERSE,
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

pub type FileIdentity = (u64, [u8; 16]);

pub(crate) fn full_identity(path: &Path) -> io::Result<FileIdentity> {
    handle_full_identity(&open_attributes(path)?)
}

/// Return the volume serial and full file ID without opening a pathname.
pub fn handle_full_identity(file: &File) -> io::Result<FileIdentity> {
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

fn require_plain_directory(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        Ok(())
    } else {
        Err(io::ErrorKind::NotADirectory.into())
    }
}

/// Pin a plain directory for handle-relative operations. The returned handle
/// allows enumeration and security inspection without reopening the path.
pub fn open_directory_no_follow(path: &Path) -> io::Result<File> {
    open_directory(path, false)
}

/// Keep each directory name stable while a pathname-based rename uses it.
pub fn open_locked_directory_no_follow(path: &Path) -> io::Result<File> {
    open_directory(path, true)
}

fn open_directory(path: &Path, lock_name: bool) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    let mut options = OpenOptions::new();
    if lock_name {
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    let file = options
        .access_mode(FILE_GENERIC_READ | FILE_TRAVERSE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    require_plain_directory(&file)?;
    Ok(file)
}

pub fn open_file_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Check whether a pathname still names the pinned directory. The probe only
/// requests attributes; the pathname is never used for relative operations.
pub fn directory_still_named(file: &File, path: &Path) -> io::Result<bool> {
    require_plain_directory(file)?;
    let probe = open_attributes(path)?;
    require_plain_directory(&probe)?;
    Ok(handle_full_identity(file)? == handle_full_identity(&probe)?)
}

/// Move an open directory to a single name under an open parent, refusing
/// reparse points and existing destinations. The source needs DELETE access.
/// The caller must keep the parent and its ancestors open without delete sharing.
pub fn rename_directory_no_replace(
    source: &File,
    parent: &File,
    parent_path: &Path,
    dest: &OsStr,
) -> io::Result<()> {
    if !dest
        .to_str()
        .is_some_and(crate::native_paths::windows_component_ok)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    const MAX_NAME: usize = 255;
    if dest.encode_wide().take(MAX_NAME + 1).count() > MAX_NAME || !parent_path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    require_plain_directory(source)?;
    if !directory_still_named(parent, parent_path)? {
        return Err(io::ErrorKind::NotFound.into());
    }

    // Win32 rejects relative targets with a non-null RootDirectory on some
    // Windows versions. Use the absolute name under the locked parent instead.
    const MAX_PATH_UNITS: usize = 32767;
    let target: Vec<_> = parent_path
        .join(dest)
        .as_os_str()
        .encode_wide()
        .take(MAX_PATH_UNITS)
        .collect();
    if target.len() >= MAX_PATH_UNITS || target.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let name_bytes = std::mem::size_of_val(target.as_slice());
    let mut info = FILE_RENAME_INFO {
        FileNameLength: name_bytes as u32,
        ..Default::default()
    };
    info.Anonymous.ReplaceIfExists = false;
    const _: () =
        assert!(std::mem::align_of::<FILE_RENAME_INFO>() <= std::mem::align_of::<usize>());
    let len = size_of::<FILE_RENAME_INFO>() + name_bytes + size_of::<u16>();
    let mut buffer = vec![0usize; len.div_ceil(size_of::<usize>())];
    let raw = buffer.as_mut_ptr().cast::<u8>();
    // SAFETY: the aligned buffer holds the OS header and the full UTF-16 name
    // with its terminator at FileName. Both handles remain open during the call.
    let ok = unsafe {
        raw.cast::<FILE_RENAME_INFO>().write(info);
        let name = raw
            .add(offset_of!(FILE_RENAME_INFO, FileName))
            .cast::<u16>();
        std::ptr::copy_nonoverlapping(target.as_ptr(), name, target.len());
        name.add(target.len()).write(0);
        SetFileInformationByHandle(
            source.as_raw_handle(),
            FileRenameInfo,
            raw.cast(),
            len as u32,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Read the opaque owner and DACL from a handle with READ_CONTROL access. This
/// is for change detection, not for deciding which permissions are private.
pub fn owner_dacl_snapshot(file: &File) -> io::Result<Vec<u32>> {
    let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0;
    // SAFETY: the live handle and length output are valid. A zero-length
    // buffer asks Windows for the required size without writing a descriptor.
    let result = unsafe {
        GetKernelObjectSecurity(
            file.as_raw_handle(),
            information,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if result == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
    }
    let mut snapshot = vec![0u32; (needed as usize).div_ceil(size_of::<u32>())];
    // SAFETY: the aligned buffer holds at least the requested number of bytes.
    // Windows writes a self-relative descriptor, so it has no process pointers.
    if unsafe {
        GetKernelObjectSecurity(
            file.as_raw_handle(),
            information,
            snapshot.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    snapshot.truncate((needed as usize).div_ceil(size_of::<u32>()));
    Ok(snapshot)
}

/// Walk the immediate children of an open directory, without opening them.
/// The returned file IDs are on the directory handle's volume.
pub fn visit_directory(
    directory: &File,
    mut visit: impl FnMut(&OsStr, [u8; 16]) -> io::Result<()>,
) -> io::Result<()> {
    const BUFFER_SIZE: usize = 64 * 1024;
    const NAME_OFFSET: usize = offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Windows directory listing",
        )
    };
    let mut buffer = vec![0u64; BUFFER_SIZE / size_of::<u64>()];
    let base = buffer.as_mut_ptr().cast::<u8>();
    let mut class = FileIdExtdDirectoryRestartInfo;
    loop {
        // SAFETY: the live directory handle and aligned, writable buffer
        // provide the arguments required by both directory information classes.
        if unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle(),
                class,
                base.cast(),
                BUFFER_SIZE as u32,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                Ok(())
            } else {
                Err(error)
            };
        }
        class = FileIdExtdDirectoryInfo;
        let mut offset = 0;
        loop {
            if offset + size_of::<FILE_ID_EXTD_DIR_INFO>() > BUFFER_SIZE
                || !offset.is_multiple_of(2)
            {
                return Err(invalid());
            }
            // SAFETY: the fixed fields fit in the initialized buffer. The
            // Windows struct consists only of integers and integer arrays.
            let entry = unsafe {
                base.add(offset)
                    .cast::<FILE_ID_EXTD_DIR_INFO>()
                    .read_unaligned()
            };
            let name_start = offset + NAME_OFFSET;
            let name_len = entry.FileNameLength as usize;
            let next = entry.NextEntryOffset as usize;
            if name_len == 0
                || !name_len.is_multiple_of(2)
                || name_len > BUFFER_SIZE - name_start
                || (next != 0 && (next < NAME_OFFSET + name_len || next > BUFFER_SIZE - offset))
            {
                return Err(invalid());
            }
            // SAFETY: the name is 2-byte aligned and contained in the buffer,
            // which is not reused until the callback has returned.
            let name = unsafe {
                std::slice::from_raw_parts(base.add(name_start).cast::<u16>(), name_len / 2)
            };
            const DOT: u16 = b'.' as u16;
            if !matches!(name, [DOT] | [DOT, DOT]) {
                visit(&OsString::from_wide(name), entry.FileId.Identifier)?;
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
    }
}

/// Delete the exact object named by a handle opened with DELETE access. A
/// directory must be empty. Never look up the object's name again for cleanup.
pub fn remove_open_file(file: File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: the live file handle and disposition buffer match the class.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } != 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
    ) {
        return Err(error);
    }
    // Older filesystems can mark the object for deletion on its last close,
    // even if they cannot unlink it while other handles remain open.
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the live file handle and disposition buffer match the class.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
