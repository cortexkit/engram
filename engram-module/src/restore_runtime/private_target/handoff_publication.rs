//! Publish one module below a private parent controlled by the daemon.
//!
//! The daemon serializes changes to staging names and the parent path. Unix
//! has no rename that compares the source inode and moves its name in one
//! operation. Check the source immediately before renaming and check the
//! destination after it. Destination creation itself is atomic and exclusive.

use super::{Directory, Node, Payload, PrivateTarget, Refusal, Request};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
#[path = "handoff_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "handoff_windows.rs"]
mod platform;
#[cfg(test)]
mod tests;

const STAGING_PREFIX: &str = ".engram-handoff-";
const DESCRIPTOR: &str = "restore.json";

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

pub(in super::super) struct StagingTarget {
    root: PrivateTarget,
    written: bool,
    receipt: Directory,
}

impl StagingTarget {
    // Keep the private target's creation records until the outer rename is
    // committed. The caller never receives a staging pathname for writing.
    pub(in super::super) fn restore(
        &mut self,
        request: Request<'_>,
    ) -> Result<serde_json::Value, Refusal> {
        if self.written || request.dry_run || request.allow_damaged {
            return Err(super::failed("invalid private handoff restore request"));
        }
        self.written = true;
        PrivateTarget::restore_using(request, |output| {
            self.root.publish(output)?;
            self.receipt = std::mem::take(output);
            Ok(())
        })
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
        });
        let mut file = platform::create_descriptor(&self.root, name, &mut node.created)?;
        after_create()?;
        file.write_all(descriptor)?;
        file.sync_all()
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    BeforeContent,
    BeforeDescriptor,
    DescriptorCreated,
    BeforeStagingFlush,
    BeforeRename,
    AfterRename,
    BeforeParentFlush,
}

pub(in super::super) fn publish<T, E>(
    parent: &Path,
    name: &OsStr,
    content: impl FnOnce(&mut StagingTarget) -> Result<(T, Vec<u8>), E>,
) -> Result<(PathBuf, T), PublicationError<E>> {
    publish_at(parent, name, content, |_, _| Ok(()))
}

fn publish_at<T, E>(
    parent_path: &Path,
    name: &OsStr,
    content: impl FnOnce(&mut StagingTarget) -> Result<(T, Vec<u8>), E>,
    mut checkpoint: impl FnMut(Point, &Path) -> io::Result<()>,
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
