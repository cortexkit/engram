//! Windows entry probes and volume identities. Reparse points are opened as
//! objects, never traversed, so neither operation inspects an external tree.

use std::{
    fs, io,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, QueryDosDeviceW,
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
};

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut value: Vec<_> = path.as_os_str().encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"));
    }
    value.push(0);
    Ok(value)
}

/// The verbatim form of `path`, which Windows also takes when it is long. Only
/// the existing parent is resolved, never a link that `path` itself may be.
fn verbatim(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a restore needs a path with a name",
        ));
    };
    Ok(parent.canonicalize()?.join(name))
}

pub(crate) fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    let from = wide(&verbatim(from)?)?;
    let to = wide(&verbatim(to)?)?;
    // SAFETY: both arguments are live, NUL-terminated UTF-16 paths. Zero flags
    // requests a same-volume move without replacing any destination.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn probe(path: &Path, single_file: bool) -> Result<(), (PathBuf, io::Error)> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err((path.into(), error)),
        Ok(_) => {}
    }
    let long = verbatim(path).map_err(|error| (path.into(), error))?;
    probe_at(path, &long, single_file)
}

/// `path` is the verbatim form of `shown`, which is what a refusal names.
fn probe_at(shown: &Path, path: &Path, single_file: bool) -> Result<(), (PathBuf, io::Error)> {
    fn visit(path: &Path, share: u32) -> io::Result<()> {
        let name = wide(path)?;
        // SAFETY: name is terminated and live. OPEN_REPARSE_POINT avoids
        // following a link in the final component.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                DELETE,
                share,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a valid owned handle. Close before read_dir
        // so the probe's own exclusive handle cannot conflict with enumeration.
        unsafe { CloseHandle(handle) };
        Ok(())
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err((shown.into(), error)),
    };
    // A single-file rename is compatible with readers that grant delete
    // sharing. Moving a tree retains the conservative exclusive checks for
    // its root and all descendants.
    let share = if single_file && metadata.is_file() && !crate::native_paths::is_link(&metadata) {
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    } else {
        0
    };
    visit(path, share).map_err(|error| (shown.into(), error))?;
    if metadata.is_dir() && !crate::native_paths::is_link(&metadata) {
        for child in fs::read_dir(path).map_err(|error| (shown.into(), error))? {
            let child = child.map_err(|error| (shown.into(), error))?;
            probe_at(&shown.join(child.file_name()), &child.path(), false)?;
        }
    }
    Ok(())
}

pub(crate) fn volume_name(path: &Path) -> io::Result<Option<String>> {
    let name = wide(path)?;
    let mut mount = vec![0u16; 32768];
    // SAFETY: input is terminated, output holds mount.len() UTF-16 units.
    if unsafe { GetVolumePathNameW(name.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0 {
        return Ok(None);
    }
    // A subst alias is a DOS-device redirection, not an identified volume mount.
    if mount.get(1) == Some(&(b':' as u16)) {
        let drive = [mount[0], mount[1], 0];
        let mut device = vec![0u16; 32768];
        // SAFETY: drive is terminated and device has its advertised capacity.
        if unsafe { QueryDosDeviceW(drive.as_ptr(), device.as_mut_ptr(), device.len() as u32) } == 0
        {
            return Ok(None);
        }
        let end = device.iter().position(|c| *c == 0).unwrap_or(device.len());
        if String::from_utf16_lossy(&device[..end]).starts_with("\\??\\") {
            return Ok(None);
        }
    }
    let mut guid = vec![0u16; 128];
    // SAFETY: mount is a terminated API output and guid has advertised capacity.
    if unsafe {
        GetVolumeNameForVolumeMountPointW(mount.as_ptr(), guid.as_mut_ptr(), guid.len() as u32)
    } == 0
    {
        return Ok(None);
    }
    let end = guid.iter().position(|c| *c == 0).unwrap_or(guid.len());
    Ok(Some(String::from_utf16_lossy(&guid[..end]).to_lowercase()))
}
