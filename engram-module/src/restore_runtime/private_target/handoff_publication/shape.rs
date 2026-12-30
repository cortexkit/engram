use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Serialize};

use super::{Directory, Payload, DESCRIPTOR};

/// A metadata-only receipt for the tree whose bytes were verified when written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::restore_runtime) struct FolderShape(BTreeMap<String, Child>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Child {
    Directory(FolderShape),
    File(u64),
}

impl FolderShape {
    pub(super) fn staged(dir: &Directory) -> Option<Self> {
        let entries = dir
            .0
            .iter()
            .map(|(name, node)| {
                let child = match &node.payload {
                    Payload::Directory(dir) => Child::Directory(Self::staged(dir)?),
                    Payload::File(_, prepared) if !prepared.symlink => Child::File(prepared.bytes),
                    _ => return None,
                };
                Some((name.to_str()?.to_owned(), child))
            })
            .collect::<Option<_>>()?;
        Some(Self(entries))
    }

    pub(in crate::restore_runtime) fn matches(&self, root: &Path) -> bool {
        self.inspect(root, true).is_some()
    }

    fn inspect(&self, dir: &Path, root: bool) -> Option<()> {
        let mut matched = 0;
        let mut descriptor = false;
        for entry in fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let metadata = plain_metadata(&entry.path())?;
            if root && name == DESCRIPTOR {
                if !metadata.is_file() || descriptor {
                    return None;
                }
                descriptor = true;
                continue;
            }
            match self.0.get(name.to_str()?)? {
                Child::Directory(inner) if metadata.is_dir() => {
                    inner.inspect(&entry.path(), false)?
                }
                Child::File(bytes) if metadata.is_file() && metadata.len() == *bytes => (),
                _ => return None,
            }
            matched += 1;
        }
        (matched == self.0.len() && (!root || descriptor)).then_some(())
    }

    pub(in crate::restore_runtime) fn read_verified(root: &Path) -> Option<Self> {
        Self::read(root, true)
    }

    fn read(dir: &Path, root: bool) -> Option<Self> {
        let mut shape = BTreeMap::new();
        for entry in fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if root && name == DESCRIPTOR {
                continue;
            }
            let metadata = plain_metadata(&entry.path())?;
            let child = if metadata.is_dir() {
                Child::Directory(Self::read(&entry.path(), false)?)
            } else if metadata.is_file() {
                Child::File(metadata.len())
            } else {
                return None;
            };
            shape.insert(name, child);
        }
        Some(Self(shape))
    }
}

fn plain_metadata(path: &Path) -> Option<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).ok()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // A reparse point can redirect a directory even if its file type
        // appears ordinary to this process.
        if metadata.file_attributes() & 0x400 != 0 {
            return None;
        }
    }
    Some(metadata)
}
