use std::{fs::File, io, path::Path};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as native;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as native;

pub(super) use native::{Directory, Root};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Local {
    Missing,
    Other,
    File([u8; 32]),
}

fn fingerprint(file: File) -> io::Result<Local> {
    let meta = file.metadata()?;
    if !meta.is_file() || engram_core::native_paths::is_link(&meta) {
        return Ok(Local::Other);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    Ok(Local::File(*hasher.finalize().as_bytes()))
}

pub(super) fn split(path: &str) -> (&Path, &str) {
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    (Path::new(parent), name)
}

pub(super) fn read(dir: Option<&native::Directory>, name: &str) -> io::Result<Local> {
    dir.map_or(Ok(Local::Missing), |dir| dir.read(name))
}

pub(super) struct Temp<'a> {
    dir: &'a native::Directory,
    name: String,
    installed: bool,
}

impl<'a> Temp<'a> {
    pub(super) fn create(dir: &'a native::Directory) -> io::Result<(Self, File)> {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
        let name = format!(".engram-bring-{}.tmp", crate::hex16(&nonce));
        let file = dir.create_file(&name)?;
        Ok((
            Self {
                dir,
                name,
                installed: false,
            },
            file,
        ))
    }

    pub(super) fn install(mut self, name: &str) -> io::Result<()> {
        self.dir.rename(&self.name, name)?;
        self.installed = true;
        self.dir.sync()
    }
}

impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if !self.installed {
            let _ = self.dir.remove(&self.name);
        }
    }
}

pub(super) fn set_mode(file: &File, mode: u16) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::{fs::Permissions, os::unix::fs::PermissionsExt};
        file.set_permissions(Permissions::from_mode(0o600 | (u32::from(mode) & 0o111)))?;
    }
    #[cfg(windows)]
    let _ = (file, mode);
    Ok(())
}
