use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

use engram_core::private_fs;
use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;

use super::{FrameOpener, ObjectIndex, Result, Stop, FRAME_PLAIN_LEN, FRAME_WIRE_LEN};
use crate::hub_objects::{ImportObject, ObjectRef};

const FRAME_OVERHEAD: u64 = (FRAME_WIRE_LEN - FRAME_PLAIN_LEN) as u64;
pub(crate) const DISK_MARGIN: u64 = 16 * 1024 * 1024;

pub(super) fn disk_needed(wire_bytes: u64) -> u64 {
    // The spool and the growing database coexist until the import finishes.
    wire_bytes.saturating_mul(2).saturating_add(DISK_MARGIN)
}

/// Free space a restore needs for one stream read straight from a local
/// archive: only the database grows, so one copy of the stream plus margin.
pub(super) fn archive_disk_needed(wire_bytes: u64) -> u64 {
    wire_bytes.saturating_add(DISK_MARGIN)
}

pub(super) fn maximum_wire_size(plain: u64) -> u64 {
    // At an exact frame boundary the sealer can emit an empty final frame.
    plain.saturating_add((plain / FRAME_PLAIN_LEN as u64 + 1).saturating_mul(FRAME_OVERHEAD))
}

pub(super) fn check_import_space(
    database: &Path,
    spool: &Path,
    database_bytes: u64,
    spool_bytes: u64,
    free_space: impl Fn(&Path) -> io::Result<u64>,
) -> Result<()> {
    let database_bytes = database_bytes.saturating_add(DISK_MARGIN);
    if spool_bytes == 0 {
        return check_free_space(database, database_bytes, free_space);
    }
    let spool_path = match fs::symlink_metadata(spool) {
        Ok(metadata) if metadata.is_dir() && !engram_core::native_paths::is_link(&metadata) => {
            spool
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => spool.parent().unwrap_or(spool),
        _ => return Err(Stop::defer("spool", "root is not a plain directory")),
    };
    if same_volume(database, spool_path).map_err(disk_error)? {
        check_free_space(
            database,
            database_bytes.saturating_add(spool_bytes),
            free_space,
        )
    } else {
        check_free_space(database, database_bytes, &free_space)?;
        check_free_space(spool_path, spool_bytes, free_space)
    }
}

#[cfg(unix)]
fn same_volume(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(a)?.dev() == fs::metadata(b)?.dev())
}

#[cfg(windows)]
fn same_volume(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetVolumePathNameW(file: *const u16, volume: *mut u16, capacity: u32) -> i32;
        fn GetVolumeNameForVolumeMountPointW(
            path: *const u16,
            name: *mut u16,
            capacity: u32,
        ) -> i32;
    }
    fn volume(path: &Path) -> io::Result<String> {
        let path = fs::canonicalize(path)?;
        let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut mount = vec![0u16; 32768];
        // The name is terminated and the output has capacity UTF-16 units.
        if unsafe { GetVolumePathNameW(name.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // Compare volume GUIDs when available: one volume can have multiple
        // mount paths. Network shares may only have a mount path.
        let mut guid = [0u16; 128];
        // The mount is terminated by GetVolumePathNameW; the GUID buffer is writable.
        if unsafe {
            GetVolumeNameForVolumeMountPointW(mount.as_ptr(), guid.as_mut_ptr(), guid.len() as u32)
        } != 0
        {
            let end = guid.iter().position(|&ch| ch == 0).unwrap_or(guid.len());
            return Ok(String::from_utf16_lossy(&guid[..end]).to_lowercase());
        }
        let end = mount.iter().position(|&ch| ch == 0).unwrap_or(mount.len());
        Ok(String::from_utf16_lossy(&mount[..end]).to_lowercase())
    }
    Ok(volume(a)? == volume(b)?)
}

/// Refuse `receiver_disk_full` unless `root`'s filesystem has `needed` bytes
/// free. A spool root that does not exist yet is measured at its parent.
pub(super) fn check_free_space(
    root: &Path,
    needed: u64,
    free_space: impl FnOnce(&Path) -> io::Result<u64>,
) -> Result<()> {
    #[cfg(windows)]
    let file_directory;
    let path = match fs::symlink_metadata(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => root.parent().unwrap_or(root),
        #[cfg(windows)]
        Ok(metadata) if !metadata.is_dir() => {
            // Windows queries free space with a directory. Resolve the file
            // first so a link still measures the volume containing the DB.
            file_directory = fs::canonicalize(root).map_err(disk_error)?;
            file_directory.parent().unwrap_or(root)
        }
        _ => root,
    };
    if free_space(path).map_err(disk_error)? < needed {
        return Err(Stop::code("receiver_disk_full"));
    }
    Ok(())
}

/// Check a sealed object's wire length against the stream's plaintext
/// length, refusing lengths no sealer produces.
pub(super) fn check_wire_length(wire_len: u64, frame_count: u64, plain_len: u64) -> Result<()> {
    let frames = wire_len.div_ceil(FRAME_WIRE_LEN as u64);
    if frames == 0
        || frames != frame_count
        || (wire_len - 1) % FRAME_WIRE_LEN as u64 + 1 < FRAME_OVERHEAD
        // A full non-final frame may be followed by an empty final frame.
        || wire_len - frames * FRAME_OVERHEAD != plain_len
    {
        return Err(Stop::code("verify_failed"));
    }
    Ok(())
}

pub(super) struct Download {
    object: ImportObject,
    remaining: u64,
    frames: u64,
}

impl Download {
    pub(super) fn new(object: ImportObject) -> Result<Self> {
        let size = object.wire_len;
        let frames = size.div_ceil(FRAME_WIRE_LEN as u64);
        if frames == 0
            || frames != object.frame_count
            || (size - 1) % FRAME_WIRE_LEN as u64 + 1 < FRAME_OVERHEAD
        {
            return Err(Stop::code("verify_failed"));
        }
        Ok(Self {
            object,
            remaining: size,
            frames,
        })
    }

    pub(super) fn check_stream_length(&self, len: u64) -> Result<()> {
        check_wire_length(self.size(), self.frames, len)
    }

    pub(super) fn size(&self) -> u64 {
        self.object.wire_len
    }

    pub(super) fn hub_object(&self) -> Option<ObjectRef> {
        self.object.hub_object.clone()
    }

    pub(super) async fn next(&mut self) -> Result<Option<(Vec<u8>, bool)>> {
        let expected = self.remaining.min(FRAME_WIRE_LEN as u64);
        match self.object.chunks.next().await.transpose()? {
            None if expected == 0 => Ok(None),
            Some(wire) if expected != 0 && wire.len() as u64 == expected => {
                self.remaining -= expected;
                Ok(Some((wire, self.remaining == 0)))
            }
            _ => Err(Stop::code("verify_failed")),
        }
    }
}

pub(super) struct Spool {
    dir: PathBuf,
}

impl Spool {
    pub(super) fn create(
        root: &Path,
        id: [u8; 16],
        needed: u64,
        free_space: impl FnOnce(&Path) -> io::Result<u64>,
    ) -> Result<(Self, tokio::fs::File)> {
        private_fs::create_dir_all(root).map_err(disk_error)?;
        let metadata = fs::symlink_metadata(root).map_err(disk_error)?;
        if !metadata.is_dir() || engram_core::native_paths::is_link(&metadata) {
            return Err(Stop::defer("spool", "root is not a plain directory"));
        }
        if free_space(root).map_err(disk_error)? < needed {
            return Err(Stop::code("receiver_disk_full"));
        }
        let dir = root.join(crate::hex16(&id));
        remove(&dir).map_err(disk_error)?;
        private_fs::create_dir(&dir).map_err(disk_error)?;
        let spool = Self { dir };
        let file = private_fs::open_options()
            .write(true)
            .create_new(true)
            .open(spool.path())
            .map_err(disk_error)?;
        Ok((spool, tokio::fs::File::from_std(file)))
    }

    fn path(&self) -> PathBuf {
        self.dir.join("stream.frames")
    }

    pub(super) fn reader(
        &self,
        key: &[u8; 32],
        id: [u8; 16],
        index: usize,
        size: u64,
    ) -> io::Result<Reader<File>> {
        Ok(Reader::new(File::open(self.path())?, key, id, index, size))
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if let Err(error) = remove(&self.dir) {
            tracing::warn!(
                error = %error,
                "could not remove the temporary files of a session that was received"
            );
        }
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(super) fn sweep(root: &Path) {
    if fs::symlink_metadata(root)
        .is_ok_and(|m| m.is_dir() && !engram_core::native_paths::is_link(&m))
    {
        match fs::read_dir(root) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .and_then(engram_core::wire_hex::decode::<16>)
                        .is_some()
                    {
                        if let Err(error) = remove(&entry.path()) {
                            tracing::warn!(
                                error = %error,
                                "could not remove the temporary files of a session that was \
                                received"
                            );
                        }
                    }
                }
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "could not look for temporary files of received sessions"
                )
            }
        }
    }
}

fn disk_error(error: io::Error) -> Stop {
    if error.kind() == io::ErrorKind::StorageFull {
        Stop::code("receiver_disk_full")
    } else {
        Stop::defer("spool", error)
    }
}

pub(super) async fn write_frame(file: &mut tokio::fs::File, wire: &[u8]) -> Result<()> {
    file.write_all(wire).await.map_err(disk_error)
}

pub(super) async fn finish(mut file: tokio::fs::File) -> Result<()> {
    file.flush().await.map_err(disk_error)
}

/// Plaintext of one sealed stream object read from `file`, which must end
/// where the object ends.
pub(super) struct Reader<R> {
    file: R,
    remaining: u64,
    opener: Option<FrameOpener>,
    wire: Vec<u8>,
    plain: io::Cursor<Vec<u8>>,
}

impl<R: Read> Reader<R> {
    pub(super) fn new(file: R, key: &[u8; 32], id: [u8; 16], index: usize, size: u64) -> Self {
        Self {
            file,
            remaining: size,
            opener: Some(FrameOpener::new(key, &id, ObjectIndex::Stream(index))),
            wire: Vec::new(),
            plain: std::io::Cursor::new(Vec::new()),
        }
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            let copied = self.plain.read(dst)?;
            if copied != 0 || self.opener.is_none() {
                return Ok(copied);
            }
            let len = self.remaining.min(FRAME_WIRE_LEN as u64) as usize;
            self.wire.resize(len, 0);
            self.file.read_exact(&mut self.wire)?;
            self.remaining -= len as u64;
            let last = self.remaining == 0;
            let invalid =
                |_| io::Error::new(io::ErrorKind::InvalidData, "invalid hub frame in spool");
            self.plain = io::Cursor::new(
                self.opener
                    .as_mut()
                    .unwrap()
                    .open_frame(&self.wire, last)
                    .map_err(invalid)?,
            );
            if last {
                self.opener.take().unwrap().finish().map_err(invalid)?;
                if self.file.read(&mut [0])? != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in hub spool",
                    ));
                }
            }
        }
    }
}
