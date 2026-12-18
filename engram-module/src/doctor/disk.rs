use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Path, PathBuf},
};

use cortexkit_doctor::{module::CheckError, EvidenceValue, Finding, Severity};
use engram_core::native_paths::is_link;

use super::{evidence, report, summaries};

pub(super) const MIB: u64 = 1024 * 1024;

pub(super) struct Space {
    pub available: u64,
}

pub(super) fn space(path: &Path) -> io::Result<Space> {
    let stats = fs4::statvfs(path)?;
    Ok(Space {
        available: stats.available_space(),
    })
}

pub(super) const LOW_SPACE: u64 = 10 * 1024 * MIB;

pub(super) fn check_space(space: Space, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    // A nightly backup stages up to about 10 GB before it uploads. A share of
    // the disk is no guide: 4 % of a large disk still holds many backups.
    if space.available < LOW_SPACE {
        findings.push(report(
            "disk.low",
            Severity::Warning,
            summaries::DISK_LOW,
            vec![evidence(
                "free_bytes",
                EvidenceValue::Bytes(space.available),
            )?],
        )?);
    }
    Ok(())
}

/// Do not follow links or open a FIFO, socket or device in a data directory.
pub(super) fn plain(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !is_link(&meta) && (meta.is_file() || meta.is_dir()) => Ok(Some(meta)),
        Ok(_) => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn directory(path: &Path) -> bool {
    plain(path).is_ok_and(|meta| meta.is_some_and(|meta| meta.is_dir()))
}

pub(super) fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn open(path: &Path) -> io::Result<Option<File>> {
    match plain(path)? {
        None => return Ok(None),
        Some(meta) if !meta.is_file() => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
        Some(_) => {}
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || is_link(&meta) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(Some(file))
}

pub(super) fn read_limited(file: File, buffer: &mut Vec<u8>, limit: u64) -> io::Result<()> {
    if file.metadata()?.len() > limit {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    file.take(limit + 1).read_to_end(buffer)?;
    if buffer.len() as u64 > limit {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(())
}

/// Checks use shallow walks and cap each inventory, so an oversized directory
/// cannot turn an offline quick check into an unbounded crawl.
pub(super) fn children(dir: &Path, limit: usize) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)?.take(limit + 1) {
        paths.push(entry?.path());
    }
    if paths.len() > limit {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    paths.sort_unstable();
    Ok(paths)
}
