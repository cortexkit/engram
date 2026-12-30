//! Publish one module below a private parent controlled by the daemon.
//!
//! The daemon serializes changes to staging names and the parent path. Unix
//! has no rename that compares the source inode and moves its name in one
//! operation. Check the source immediately before renaming and check the
//! destination after it. Destination creation itself is atomic and exclusive.

use super::{
    output_tree, prepare_files, private_destinations, scratch_path, Directory, Node, Payload,
    PrepareFilesError, PrivateTarget,
};
use cortexkit_restore::folder::{Destination, DOCUMENT_NAME as DESCRIPTOR};
use engram_core::commit::Entry;
use engram_core::restore::{page_map_tip, ChunkSource, RestoreError};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

mod file_destinations;
#[cfg(unix)]
#[path = "handoff_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "handoff_windows.rs"]
mod platform;
mod shape;
#[cfg(test)]
mod tests;
pub(in super::super) use shape::FolderShape;

const STAGING_PREFIX: &str = ".engram-handoff-";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(in super::super) enum PublicationError<E> {
    #[error("invalid handoff destination name")]
    InvalidDestination,
    #[error("unsafe handoff parent")]
    UnsafeParent,
    #[error("handoff destination is occupied")]
    Occupied,
    #[error("could not create private handoff staging")]
    CreateStaging,
    #[error("handoff content writer failed")]
    Content(E),
    #[error("handoff staging changed")]
    StagingChanged,
    #[error("could not write and flush handoff descriptor")]
    Descriptor,
    #[error("could not flush handoff staging")]
    FlushStaging,
    #[error("exclusive handoff rename failed")]
    Rename,
    #[error("handoff was renamed but its destination could not be verified")]
    PublishedIdentityUnconfirmed,
    #[error("handoff published, durability unconfirmed")]
    PublishedDurabilityUnconfirmed,
}

pub(in super::super) struct ContentRequest<'a> {
    pub progress: &'a engram_core::restore::RestoreCheckProgress,
    pub done: Option<&'a std::sync::atomic::AtomicU64>,
    pub restore_root: &'a Path,
    pub restore_id: [u8; 16],
    pub entries: &'a [Entry],
    pub source: &'a dyn ChunkSource,
    pub file_destinations: &'a [(&'a str, &'a str)],
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(in super::super) enum ContentError {
    #[error("could not create private restore scratch")]
    Scratch,
    #[error("could not read a selected object")]
    ObjectUnavailable,
    #[error("a selected object or item failed verification")]
    CorruptObject,
    #[error("selected object needs a key that is unavailable")]
    KeyUnavailable,
    #[error("a selected database is damaged")]
    DatabaseDamaged,
    #[error("a selected database could not be checked")]
    DatabaseUnchecked,
    #[error("could not materialize selected content")]
    Materialization,
    #[error("could not write the verified private target")]
    Write,
    #[error("a file destination requires exactly one file in the handoff entry directory")]
    FileDestinationShape,
    #[error("could not digest a verified handoff entry")]
    EntryDigest,
    #[error("could not encode the restore descriptor within the size limit")]
    EncodeDescriptor,
    #[error("the confirmed restore did not authorize publication")]
    Authorization(crate::restore_runtime::confirmed::Refusal),
}

impl From<PrepareFilesError> for ContentError {
    fn from(error: PrepareFilesError) -> Self {
        match error {
            PrepareFilesError::Scratch(_) => Self::Scratch,
            PrepareFilesError::Restore(error) => match error {
                RestoreError::ObjectReadUnavailable(_) => Self::ObjectUnavailable,
                RestoreError::KeyUnavailable(_) => Self::KeyUnavailable,
                RestoreError::ObjectCorrupt(_)
                | RestoreError::ValidationFailed(_)
                | RestoreError::PageMap(_) => Self::CorruptObject,
                _ => Self::Materialization,
            },
        }
    }
}

pub(in super::super) struct StagingTarget {
    root: PrivateTarget,
    written: bool,
    receipt: Directory,
}

impl StagingTarget {
    pub(in super::super) fn folder_shape(&self) -> Result<FolderShape, ContentError> {
        FolderShape::staged(&self.receipt).ok_or(ContentError::EntryDigest)
    }
    // Keep the private target's creation records until the outer rename is
    // committed. The caller never receives a staging pathname for writing.
    pub(in super::super) fn restore(
        &mut self,
        request: ContentRequest<'_>,
    ) -> Result<(), ContentError> {
        let ContentRequest {
            progress,
            done,
            restore_root,
            restore_id,
            entries,
            source,
            file_destinations,
        } = request;
        if self.written {
            return Err(ContentError::Write);
        }
        self.written = true;
        let work = scratch_path(restore_root, &restore_id);
        let targets = private_destinations(entries, &work.join("preview-target"))
            .map_err(|_| ContentError::Materialization)?;
        let (_scratch, prepared, _) =
            prepare_files(restore_root, &work, entries, source, Some(progress), done)?;
        for entry in entries {
            let prep = prepared
                .0
                .get(&entry.entry_id)
                .ok_or(ContentError::Materialization)?;
            for item in &entry.items {
                if let Some(tip) = page_map_tip(item) {
                    // Page verification checks each page against the authenticated
                    // map. The item itself records the map digest and total length.
                    if item.digest != tip.digest
                        || prep
                            .nodes
                            .get(&item.path)
                            .is_none_or(|node| node.bytes != item.raw_len)
                    {
                        return Err(ContentError::CorruptObject);
                    }
                }
            }
            if let Some(finding) = prep.database_findings.values().next() {
                // Ordinary restore formats and logs the SQLite detail. Handoff
                // needs only the typed verdict, never diagnostics from SQLite.
                return Err(if finding.checked {
                    ContentError::DatabaseDamaged
                } else {
                    ContentError::DatabaseUnchecked
                });
            }
        }
        let mut output = output_tree(&work, entries, &targets, prepared, |_, _| {})
            .map_err(|_| ContentError::Write)?;
        file_destinations::normalize(&work, &mut output, file_destinations)?;
        request_sha256(&mut output);
        self.root
            .publish(&mut output)
            .map_err(|_| ContentError::Write)?;
        self.receipt = output;
        Ok(())
    }

    pub(in super::super) fn entry_digest(
        &self,
        path: &str,
        destination: Destination<'_>,
    ) -> Result<String, ContentError> {
        let Some(Payload::Directory(dir)) =
            self.receipt.0.get(OsStr::new(path)).map(|n| &n.payload)
        else {
            return Err(ContentError::EntryDigest);
        };
        if matches!(destination, Destination::File(_))
            && !(dir.0.len() == 1
                && dir
                    .0
                    .values()
                    .all(|node| matches!(node.payload, Payload::File(..))))
        {
            return Err(ContentError::FileDestinationShape);
        }
        let mut files = BTreeMap::new();
        digest_files(dir, "", &mut files)?;
        let mut digest = Sha256::new();
        for (path, sha256) in files {
            digest.update(crate::hex32(sha256));
            digest.update(b"  ");
            digest.update(path);
            digest.update(b"\n");
        }
        Ok(crate::hex32(&digest.finalize().into()))
    }

    fn write_descriptor(
        &mut self,
        descriptor: &[u8],
        after_create: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let name = OsStr::new(DESCRIPTOR);
        let std::collections::btree_map::Entry::Vacant(slot) = self.receipt.0.entry(name.into())
        else {
            return Err(io::ErrorKind::AlreadyExists.into());
        };
        let node = slot.insert(Node {
            payload: Payload::Descriptor,
            created: None,
            sha256: None,
        });
        let mut file = platform::create_descriptor(&self.root, name, &mut node.created)?;
        after_create()?;
        file.write_all(descriptor)?;
        file.sync_all()
    }
}

fn request_sha256(dir: &mut Directory) {
    for node in dir.0.values_mut() {
        match &mut node.payload {
            Payload::Directory(child) => request_sha256(child),
            Payload::File(..) => node.sha256 = Some([0; 32]),
            Payload::Descriptor => {}
        }
    }
}

fn digest_files<'a>(
    dir: &'a Directory,
    prefix: &str,
    files: &mut BTreeMap<String, &'a [u8; 32]>,
) -> Result<(), ContentError> {
    for (name, node) in &dir.0 {
        let name = name.to_str().ok_or(ContentError::EntryDigest)?;
        if name.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
            return Err(ContentError::EntryDigest);
        }
        let path = format!("{prefix}{name}");
        match &node.payload {
            Payload::Directory(child) => digest_files(child, &format!("{path}/"), files)?,
            Payload::File(_, prepared) if !prepared.symlink => {
                files.insert(path, node.sha256.as_ref().ok_or(ContentError::EntryDigest)?);
            }
            _ => return Err(ContentError::EntryDigest),
        }
    }
    Ok(())
}

pub(super) fn hash_verified_copy(
    file: &File,
    verified: &mut blake3::Hasher,
    sha256: &mut [u8; 32],
) -> io::Result<()> {
    struct DigestReader<'a> {
        file: &'a File,
        sha256: Sha256,
    }

    impl Read for DigestReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = self.file.read(buf)?;
            self.sha256.update(&buf[..len]);
            Ok(len)
        }
    }

    // Hash the same bytes BLAKE3 verifies, through the file handle used to write
    // them. Reopening paths would add an opportunity to hash a different file.
    let mut reader = DigestReader {
        file,
        sha256: Sha256::new(),
    };
    verified.update_reader(&mut reader)?;
    *sha256 = reader.sha256.finalize().into();
    Ok(())
}

fn new_stage_name() -> Result<OsString, getrandom::Error> {
    let mut random = [0; 16];
    getrandom::getrandom(&mut random)?;
    Ok(format!("{STAGING_PREFIX}{}", crate::hex16(&random)).into())
}

fn valid_destination(name: &OsStr) -> bool {
    matches!(Path::new(name).components().next(), Some(Component::Normal(part)) if part == name)
        && name.to_str().is_some_and(|name| {
            engram_core::native_paths::windows_component_ok(name)
                && !name.to_ascii_lowercase().starts_with(STAGING_PREFIX)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Point {
    FileCopied,
    BeforeContent,
    BeforeDescriptor,
    DescriptorCreated,
    BeforeStagingFlush,
    BeforeRename,
    AfterRename,
    BeforeParentFlush,
}

type Fault = Box<dyn FnMut(Point) -> io::Result<()>>;

thread_local! {
    static FAULT: std::cell::RefCell<Option<Fault>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(in super::super) fn with_fault<T>(fault: Fault, work: impl FnOnce() -> T) -> T {
    struct Reset(Option<Fault>);
    impl Drop for Reset {
        fn drop(&mut self) {
            FAULT.with(|slot| slot.replace(self.0.take()));
        }
    }
    let _reset = Reset(FAULT.with(|slot| slot.replace(Some(fault))));
    work()
}

pub(super) fn checkpoint(point: Point) -> io::Result<()> {
    FAULT.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .map_or(Ok(()), |fault| fault(point))
    })
}

#[cfg(test)]
pub(in super::super) fn publish<T, E>(
    parent: &Path,
    name: &OsStr,
    content: impl FnOnce(&mut StagingTarget) -> Result<(T, Vec<u8>), E>,
) -> Result<(PathBuf, T), PublicationError<E>> {
    publish_guarded(parent, name, content, |_| Ok(()))
}

pub(in super::super) fn publish_guarded<T, E>(
    parent: &Path,
    name: &OsStr,
    content: impl FnOnce(&mut StagingTarget) -> Result<(T, Vec<u8>), E>,
    authorize: impl FnOnce(&T) -> Result<(), E>,
) -> Result<(PathBuf, T), PublicationError<E>> {
    publish_at(
        parent,
        name,
        content,
        |point, _| checkpoint(point),
        authorize,
    )
}

pub(in super::super) fn check_private_dir(path: &Path) -> bool {
    platform::Parent::open(path).is_ok()
}

pub(in super::super) fn inspect_private_dir<T, E: From<io::Error>>(
    path: &Path,
    inspect: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let directory = platform::Parent::open(path)?;
    let result = inspect()?;
    directory.check()?;
    Ok(result)
}

pub(in super::super) fn flush_private_dir(path: &Path) -> io::Result<()> {
    platform::Parent::open(path)?.flush()
}

fn publish_at<T, E>(
    parent_path: &Path,
    name: &OsStr,
    content: impl FnOnce(&mut StagingTarget) -> Result<(T, Vec<u8>), E>,
    mut checkpoint: impl FnMut(Point, &Path) -> io::Result<()>,
    authorize: impl FnOnce(&T) -> Result<(), E>,
) -> Result<(PathBuf, T), PublicationError<E>> {
    use PublicationError::*;

    if !valid_destination(name) {
        return Err(InvalidDestination);
    }
    let parent = platform::Parent::open(parent_path).map_err(|_| UnsafeParent)?;
    if parent.occupied(name).map_err(|_| UnsafeParent)? {
        return Err(Occupied);
    }
    let destination = parent_path.join(name);
    let stage_name = new_stage_name().map_err(|_| CreateStaging)?;
    let stage_path = parent_path.join(&stage_name);
    let (root, identity) = parent
        .create_stage(&stage_name)
        .map_err(|_| CreateStaging)?;
    let mut stage = StagingTarget {
        root,
        written: false,
        receipt: Directory::default(),
    };
    let mut closed = None;
    let mut published = false;
    let result = (|| {
        checkpoint(Point::BeforeContent, &stage_path).map_err(|_| StagingChanged)?;
        let check_source = || {
            parent.check().map_err(|_| UnsafeParent)?;
            parent
                .check_child(&stage_name, &identity)
                .map_err(|_| StagingChanged)
        };
        check_source()?;
        let (value, descriptor) = content(&mut stage).map_err(Content)?;
        checkpoint(Point::BeforeDescriptor, &stage_path).map_err(|_| Descriptor)?;
        check_source()?;
        platform::check_contents(&stage).map_err(|_| StagingChanged)?;
        stage
            .write_descriptor(&descriptor, || {
                checkpoint(Point::DescriptorCreated, &stage_path)
            })
            .map_err(|_| Descriptor)?;
        check_source()?;
        checkpoint(Point::BeforeStagingFlush, &stage_path)
            .and_then(|()| platform::flush_stage(&stage.root))
            .map_err(|_| FlushStaging)?;
        checkpoint(Point::BeforeRename, &stage_path).map_err(|_| Rename)?;
        check_source()?;
        platform::check_contents(&stage).map_err(|_| StagingChanged)?;
        closed = Some(platform::close(&mut stage).map_err(|_| StagingChanged)?);
        authorize(&value).map_err(Content)?;
        check_source()?;
        parent
            .rename_exclusive(&stage_name, name, &stage.root)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists
                    || parent.occupied(name).unwrap_or(false)
                {
                    Occupied
                } else {
                    Rename
                }
            })?;
        published = true;
        checkpoint(Point::AfterRename, &destination).map_err(|_| PublishedIdentityUnconfirmed)?;
        parent.check().map_err(|_| PublishedIdentityUnconfirmed)?;
        parent
            .check_child(name, &identity)
            .map_err(|_| PublishedIdentityUnconfirmed)?;
        checkpoint(Point::BeforeParentFlush, &destination)
            .and_then(|()| parent.flush())
            .map_err(|_| PublishedDurabilityUnconfirmed)?;
        Ok((destination, value))
    })();
    if !published && parent.check().is_ok() && parent.is_same_child(&stage_name, &identity) {
        if let Some(closed) = closed {
            platform::rollback_closed(&stage.root, closed);
        } else {
            platform::rollback(&mut stage);
        }
        parent.remove_stage(&stage_name, &identity, &stage.root);
        drop(stage);
    }
    result
}
