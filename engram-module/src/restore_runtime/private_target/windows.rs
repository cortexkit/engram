use super::{copy_verified, failed, unsafe_target, Directory, Payload, PrivateTarget, Refusal};
use engram_core::windows_file::{
    directory_still_named, handle_full_identity, open_directory_no_follow, owner_dacl_snapshot,
    remove_open_file, visit_directory,
};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, PathBuf};

pub(super) type Created = File;

pub(super) struct Pinned {
    pub(super) file: File,
    pub(super) path: PathBuf,
    pub(super) security: Vec<u32>,
}

impl Pinned {
    fn check(&self) -> Result<(), Refusal> {
        // The pathname check only detects replacement; access and permissions
        // are always checked on the same handle used for publication.
        cortexkit_lease::verify_private_handle(&self.file).map_err(|_| unsafe_target())?;
        if !directory_still_named(&self.file, &self.path).map_err(|_| unsafe_target())?
            || owner_dacl_snapshot(&self.file).map_err(|_| unsafe_target())? != self.security
        {
            return Err(unsafe_target());
        }
        Ok(())
    }
}

impl PrivateTarget {
    pub(super) fn open_pinned(path: PathBuf) -> Result<Self, Refusal> {
        // A colon outside the volume prefix can open an alternate data stream
        // rather than the named directory itself.
        if path.components().any(|part| {
            matches!(part, Component::Normal(name) if name.encode_wide().any(|ch| ch == u16::from(b':')))
        }) {
            return Err(unsafe_target());
        }
        let file = open_directory_no_follow(&path).map_err(|_| unsafe_target())?;
        let security = owner_dacl_snapshot(&file).map_err(|_| unsafe_target())?;
        let target = Pinned {
            file,
            path,
            security,
        };
        target.check()?;
        Directory::default()
            .check_contents(&target.file)
            .map_err(|_| unsafe_target())?;
        Ok(Self(target))
    }

    pub(super) fn publish(&self, output: &mut Directory) -> Result<(), Refusal> {
        let target = &self.0;
        target.check()?;
        Directory::default()
            .check_contents(&target.file)
            .map_err(|_| unsafe_target())?;
        let publication = output.publish(&target.file);
        #[cfg(test)]
        if publication.is_ok() {
            super::super::AFTER_PRIVATE_TARGET_WRITE.with(|hook| {
                if let Some(hook) = hook.borrow_mut().take() {
                    hook();
                }
            });
        }
        let publication = publication.and_then(|()| {
            output
                .check_contents(&target.file)
                .map_err(|_| unsafe_target())
        });
        let result = target.check().and(publication);
        if result.is_err() {
            output.rollback();
        }
        result
    }
}

impl Directory {
    pub(super) fn check_contents(&self, parent: &File) -> io::Result<()> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "private target contents changed",
            )
        };
        let volume = handle_full_identity(parent)?.0;
        let mut count = 0;
        visit_directory(parent, |name, id| {
            let node = self.0.get(name).ok_or_else(invalid)?;
            let file = node.created.as_ref().ok_or_else(invalid)?;
            if handle_full_identity(file)? != (volume, id)
                || file.metadata()?.is_dir() != matches!(&node.payload, Payload::Directory(_))
            {
                return Err(invalid());
            }
            cortexkit_lease::verify_private_handle(file).map_err(io::Error::other)?;
            if let Payload::Directory(dir) = &node.payload {
                dir.check_contents(file)?;
            }
            count += 1;
            Ok(())
        })?;
        if count != self.0.len() {
            return Err(invalid());
        }
        Ok(())
    }

    fn publish(&mut self, parent: &File) -> Result<(), Refusal> {
        for (name, node) in &mut self.0 {
            match &mut node.payload {
                Payload::Directory(dir) => {
                    let file =
                        cortexkit_lease::create_private_dir_at(parent, name).map_err(creating)?;
                    let file = node.created.insert(file);
                    dir.publish(file)?;
                }
                Payload::File(src, prepared) => {
                    // Windows preparation represents symbolic links as regular
                    // placeholder files, never as reparse points.
                    if prepared.symlink {
                        return Err(failed(
                            "unexpected symlink in Windows private restore scratch",
                        ));
                    }
                    let source = File::open(src).map_err(failed)?;
                    let dest =
                        cortexkit_lease::create_private_file_at(parent, name).map_err(creating)?;
                    let dest = node.created.insert(dest);
                    copy_verified(
                        source,
                        dest,
                        prepared,
                        #[cfg(test)]
                        node.sha256.as_mut(),
                    )?;
                }
                #[cfg(test)]
                Payload::Descriptor => return Err(failed("descriptor is written after content")),
            }
        }
        Ok(())
    }

    pub(super) fn rollback(&mut self) {
        for node in self.0.values_mut() {
            if let Payload::Directory(dir) = &mut node.payload {
                dir.rollback();
            }
            if let Some(file) = node.created.take() {
                // A competing entry may now use this name. Delete only the
                // object still referenced by the original creation handle.
                if let Err(error) = remove_open_file(file) {
                    tracing::warn!(
                        error = %error,
                        "could not remove the files of a restore that was refused"
                    );
                }
            }
        }
    }
}

fn creating(error: io::Error) -> Refusal {
    match error.kind() {
        io::ErrorKind::AlreadyExists
        | io::ErrorKind::DirectoryNotEmpty
        | io::ErrorKind::NotADirectory
        | io::ErrorKind::NotFound => unsafe_target(),
        _ => failed(error),
    }
}
