use super::RestoreError;
use std::{
    fs, io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

pub(super) fn is_name_surrogate(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<bool, RestoreError> {
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(false);
    }
    let read_error = |source| RestoreError::TargetRead {
        path: path.into(),
        source,
    };
    // OPEN_REPARSE_POINT opens the tagged node itself. In particular, asking
    // for its tag cannot hydrate a cloud placeholder or enter a junction.
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(read_error)?;
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the file owns the handle and info is the output structure for
    // FileAttributeTagInfo, writable for its full advertised size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            std::ptr::from_mut(&mut info).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(read_error(io::Error::last_os_error()));
    }
    // IsReparseTagNameSurrogate in the Windows SDK tests this bit.
    if info.ReparseTag & 0x2000_0000 != 0 {
        return Ok(true);
    }
    Err(RestoreError::UnsupportedReparsePoint {
        path: path.into(),
        tag: info.ReparseTag,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{
        tests::{entry, item_for, tempdir, MemJournal, MemSource},
        *,
    };
    use std::collections::HashMap;

    #[test]
    fn restore_small_plan_refuses_non_name_surrogate_reparse_points() {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::{
            Foundation::HANDLE, Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
        };

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn DeviceIoControl(
                file: HANDLE,
                code: u32,
                input: *const u8,
                input_len: u32,
                output: *mut u8,
                output_len: u32,
                written: *mut u32,
                overlapped: *mut std::ffi::c_void,
            ) -> i32;
        }

        let base = tempdir("restore-reparse-tag");
        let live = base.join("live");
        fs::create_dir(&live).unwrap();
        let path = live.join("not-a-link");
        fs::write(&path, b"must not open as an ordinary file").unwrap();
        let file = fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .unwrap();
        // A GUID reparse record exercises a non-Microsoft, non-name-surrogate
        // tag without requiring a cloud provider or symlink privilege.
        let mut record = [0x42_u8; 25];
        record[..4].copy_from_slice(&0x42_u32.to_le_bytes());
        record[4..8].copy_from_slice(&[1, 0, 0, 0]); // one payload byte, zero reserved
        let mut written = 0;
        // SAFETY: the live file handle and record have the advertised capacity;
        // no output buffer or overlapped I/O is requested.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                0x0009_00a4,
                record.as_ptr(),
                record.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            ok,
            0,
            "set reparse record: {}",
            std::io::Error::last_os_error()
        );
        drop(file);
        let (item, (id, bytes)) = item_for("ordinary", b"restored data", [1; 16]);
        let source = MemSource(HashMap::from([(id, bytes)]));
        let run = RestoreRun {
            targets: BTreeMap::from([("e".into(), live.clone())]),
            scratch_dirs: Default::default(),
            work_dir: base.join("work"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        run.prepare(&[entry("e", vec![item])], &mut MemJournal::default())
            .unwrap();
        let error = format!("{:?}", run.plan_entry("e").unwrap_err());
        assert!(
            error.contains("UnsupportedReparsePoint") && error.contains("not-a-link"),
            "{error}"
        );
        assert!(!live.join("ordinary").exists());
        crate::restore_fs::remove(&base).unwrap();
    }
}
